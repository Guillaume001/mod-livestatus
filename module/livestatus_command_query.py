#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright (C) 2009-2012:
#    Gabes Jean, naparuba@gmail.com
#    Gerhard Lausser, Gerhard.Lausser@consol.de
#    Gregory Starck, g.starck@gmail.com
#    Hartmut Goebel, h.goebel@goebel-consult.de
#
# This file is part of Shinken.
#
# Shinken is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# Shinken is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with Shinken.  If not, see <http://www.gnu.org/licenses/>.

from .livestatus_query import LiveStatusQuery
from shinken.external_command import ExternalCommand
from shinken.log import logger


class LiveStatusCommandQuery(LiveStatusQuery):

    my_type = 'command'

    # Fallback submitter identity for COMMAND lines without an AuthUser
    # header (module option default_command_author). Set by
    # LiveStatusRequest.parse_input from the request; the client thread
    # only passes it for trusted clients (allow_commands=1 AND
    # allowed_hosts match or local unix socket). Empty -> 'anonymous'.
    default_command_author = ''

    def parse_input(self, data):
        """Parse the lines of a livestatus request.

        This function looks for keywords in input lines and
        sets the attributes of the request object

        """
        for line in data.splitlines():
            line = line.strip()
            # Tools like NagVis send KEYWORK:option, and we prefer to have
            # a space following the:
            if ':' in line and ' ' not in line:
                line = line.replace(':', ': ')
            keyword = line.split(' ')[0].rstrip(':')
            if keyword == 'COMMAND':
                _, self.extcmd = line.split(' ', 1)
            elif keyword == 'AuthUser':
                # Self-declared identity of the submitter, attached to
                # the ExternalCommand so that the daemon-side
                # enforce_command_authorization check (can_submit_commands)
                # can act on it. It remains self-declared: NOT an
                # authentication (see livestatus.cfg require_authuser).
                _, self.authuser = line.split(' ', 1)
            else:
                # This line is not valid or not implemented
                logger.warning("[Livestatus Broker Command Query] Received a line of input "
                               "which i can't handle: '%s'" % line)
                pass

    def launch_query(self):
        """ Prepare the request object's filter stacks """

        # The Response object needs to access the Query
        self.response.load(self)

        if self.extcmd:
            # External command are send back to broker
            # TODO: check and clean this:
            # Somehow this line seems to prevent us from sending external
            # commands from THruk with accents:
            # self.extcmd = self.extcmd.decode('utf8', 'replace')
            # Always attach a submitter identity: the declared AuthUser (priority),
            # then the configured default_command_author (trusted clients
            # without an AuthUser header, e.g. Thruk), then 'anonymous'
            # when absent, so that the daemon-side
            # enforce_command_authorization check fails closed on
            # anonymous submissions instead of treating them as
            # internal/system commands (author=None).
            author = self.authuser or self.default_command_author or 'anonymous'
            e = ExternalCommand(self.extcmd, author=author)
            self.return_queue.put(e)
            return []

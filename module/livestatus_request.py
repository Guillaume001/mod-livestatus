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

import time

from shinken.misc.sharedsecret import HEADER_NAME as TOKEN_HEADER_NAME

from .livestatus_query import LiveStatusQuery
from .livestatus_wait_query import LiveStatusWaitQuery
from .livestatus_command_query import LiveStatusCommandQuery


class LiveStatusRequest:

    """A class describing a livestatus request."""

    def __init__(self, data, datamgr, query_cache, db, pnp_path, return_queue, counters,
                 default_command_author=''):
        self.data = data
        # Runtime data form the global LiveStatus object
        self.datamgr = datamgr
        self.query_cache = query_cache
        self.db = db
        self.pnp_path = pnp_path
        self.return_queue = return_queue
        self.counters = counters
        # Contact name attributed to COMMAND lines without an AuthUser
        # header (module option default_command_author, only passed by the
        # client thread for trusted clients). Empty -> 'anonymous'.
        self.default_command_author = default_command_author

        self.queries = []
        # Set a timestamp for this specific request
        self.tic = time.time()

    def parse_input(self, data):
        """Parse the lines of a livestatus request.

        This function looks for keywords in input lines and
        sets the attributes of the request object

        """
        external_cmds = []
        authuser_lines = []
        query_cmds = []
        wait_cmds = []
        for line in data.splitlines():
            line = line.strip()
            # Tools like NagVis send KEYWORK:option, and we prefer to have
            # a space following the:
            if ':' in line and ' ' not in line:
                line = line.replace(':', ': ')
            keyword = line.split(' ')[0].rstrip(':')
            if len(line) == 0:
                pass
            elif keyword in ('GET',):
                query_cmds.append(line)
                wait_cmds.append(line)
            elif keyword in ('WaitObject', 'WaitCondition', 'WaitConditionOr',
                             'WaitConditionAnd', 'WaitTrigger', 'WaitTimeout'):
                wait_cmds.append(line)
            elif keyword in ('COMMAND',):
                external_cmds.append(line)
            elif keyword in ('AuthUser',):
                # Security (bypass fix of the enforce_command_authorization
                # wiring): keep the AuthUser line for the COMMAND queries too.
                # The declared submitter identity must be attached to the
                # ExternalCommand (author attribute) so the daemon-side
                # enforce_command_authorization check can act on it.
                # GET queries keep seeing the line via query_cmds (unchanged
                # behavior).
                authuser_lines.append(line)
                query_cmds.append(line)
            elif keyword in (TOKEN_HEADER_NAME,):
                # Audit F3 option A: transport-level credential line
                # (shared secret for COMMAND lines, verified by the client
                # thread BEFORE this parsing). It is NOT a query line:
                # keep it out of query_cmds so it never creates a bogus
                # LiveStatusQuery. Recognized unconditionally so a client
                # sending it while the option is disabled does not get a
                # spurious query error either.
                pass
            else:
                query_cmds.append(line)
        if len(external_cmds) > 0:
            for external_cmd in external_cmds:
                query = LiveStatusCommandQuery(self.datamgr, self.query_cache, self.db,
                                               self.pnp_path, self.return_queue, self.counters)
                # Fallback submitter identity for COMMAND lines without an
                # AuthUser header (trusted clients only, see the client
                # thread): the command query resolves
                # authuser > default_command_author > 'anonymous'.
                query.default_command_author = self.default_command_author
                # Pass the AuthUser line(s) along with the COMMAND line:
                # previously only the COMMAND line reached the command query,
                # so the declared AuthUser never arrived and the ExternalCommand
                # author was always 'anonymous' (the daemon-side authorization
                # check then could not map the submitter to a contact).
                query.parse_input('\n'.join([external_cmd] + authuser_lines))
                self.queries.append(query)
        if len(wait_cmds) > 1:
            query = LiveStatusWaitQuery(self.datamgr, self.query_cache, self.db,
                                        self.pnp_path, self.return_queue, self.counters)
            query.parse_input('\n'.join(wait_cmds))
            self.queries.append(query)
        if len(query_cmds) > 0:
            query = LiveStatusQuery(self.datamgr, self.query_cache, self.db,
                                    self.pnp_path, self.return_queue, self.counters)
            query.parse_input('\n'.join(query_cmds))
            self.queries.append(query)

#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (C) 2009-2026:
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

"""Security regression tests for the livestatus module:

- COMMAND lines (administrative external commands) are refused by default
  and only accepted from explicitly allowed clients (allow_commands +
  allowed_hosts, or the local unix socket).
- The unix socket is created with mode 0660 and the process umask is
  restored (it used to be world-writable 0777 with a leaked umask(0)).
- The default listen host is localhost and the delivered configuration
  does not expose livestatus on all interfaces.
"""

import os
import stat
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock

# Make the main shinken repo and the module package importable from a
# source checkout (no installation required).
_HERE = os.path.dirname(os.path.abspath(__file__))
_MODULE_ROOT = os.path.dirname(_HERE)                     # modules/mod-livestatus
_MAIN_ROOT = os.path.abspath(os.path.join(_MODULE_ROOT, '..', '..'))
for _p in (_MAIN_ROOT, _MODULE_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from shinken.objects.module import Module
from module.livestatus_client_thread import LiveStatusClientThread
from module.module import LiveStatus_broker

COMMAND_REQUEST = 'COMMAND [1797771844] ADD_HOST_COMMENT;localhost;1;audit;test\n\n'
GET_REQUEST = 'GET hosts\nColumns: name\n\n'


def make_client(address, allow_commands=False, allowed_hosts=None,
                require_authuser=False):
    """Minimal LiveStatusClientThread, without socket/thread init.

    require_authuser defaults to False here on purpose: this file targets
    COMMAND authorization, not the AuthUser mode (covered by
    test_livestatus_require_authuser.py). The client-thread fallback is
    fail-closed (True), so the attribute must be set explicitly.
    """
    client = object.__new__(LiveStatusClientThread)
    client.client_address = address
    client.livestatus_broker = SimpleNamespace(
        allow_commands=allow_commands,
        allowed_hosts=allowed_hosts or [],
        require_authuser=require_authuser,
    )
    client.livestatus = MagicMock()
    client.livestatus.handle_request.return_value = ('OK', False)
    client.send_response = MagicMock()
    return client


def make_broker(**params):
    conf = {'module_name': 'livestatus', 'module_type': 'livestatus'}
    conf.update(params)
    return LiveStatus_broker(Module(conf))


class TestCommandAuthorization(unittest.TestCase):
    """COMMAND lines must be refused unless the client is allowed."""

    def test_command_refused_by_default(self):
        client = make_client(('10.0.0.5', 40000), allow_commands=False)
        client.handle_request(COMMAND_REQUEST)
        client.livestatus.handle_request.assert_not_called()
        client.send_response.assert_called_once()
        output = client.send_response.call_args[0][0]
        self.assertIn('Permission denied', ''.join(output))

    def test_command_refused_for_unknown_tcp_client(self):
        client = make_client(('10.0.0.5', 40000), allow_commands=True,
                             allowed_hosts=['192.168.1.10'])
        client.handle_request(COMMAND_REQUEST)
        client.livestatus.handle_request.assert_not_called()

    def test_command_refused_when_no_allowed_hosts_configured(self):
        # Fail closed: allow_commands=1 but empty allowed_hosts
        client = make_client(('10.0.0.5', 40000), allow_commands=True,
                             allowed_hosts=[])
        client.handle_request(COMMAND_REQUEST)
        client.livestatus.handle_request.assert_not_called()

    def test_command_allowed_for_allowed_host(self):
        client = make_client(('192.168.1.10', 40000), allow_commands=True,
                             allowed_hosts=['192.168.1.10'])
        client.handle_request(COMMAND_REQUEST)
        client.livestatus.handle_request.assert_called_once()

    def test_command_allowed_from_unix_socket(self):
        # Non-tuple address = unix socket client, trusted via the socket
        # file permissions (0660).
        client = make_client('/var/lib/shinken/live', allow_commands=True)
        client.handle_request(COMMAND_REQUEST)
        client.livestatus.handle_request.assert_called_once()

    def test_command_refused_from_unix_socket_when_disabled(self):
        client = make_client('/var/lib/shinken/live', allow_commands=False)
        client.handle_request(COMMAND_REQUEST)
        client.livestatus.handle_request.assert_not_called()

    def test_get_request_never_blocked(self):
        client = make_client(('10.0.0.5', 40000), allow_commands=False)
        client.handle_request(GET_REQUEST)
        client.livestatus.handle_request.assert_called_once()

    def test_command_detection(self):
        self.assertFalse(
            LiveStatusClientThread._request_contains_command(GET_REQUEST))
        self.assertTrue(
            LiveStatusClientThread._request_contains_command(COMMAND_REQUEST))
        # NagVis style "COMMAND:..." without space after the colon
        self.assertTrue(LiveStatusClientThread._request_contains_command(
            'COMMAND: [1797771844] SCHEDULE_HOST_DOWNTIME;localhost\n\n'))
        # A command word inside a GET filter must not trigger the check
        self.assertFalse(LiveStatusClientThread._request_contains_command(
            'GET hosts\nFilter: name = COMMANDX\n\n'))


class TestModuleConfiguration(unittest.TestCase):

    def test_default_host_is_localhost(self):
        broker = make_broker()
        self.assertEqual('127.0.0.1', broker.host)

    def test_allow_commands_disabled_by_default(self):
        broker = make_broker()
        self.assertFalse(broker.allow_commands)

    def test_host_star_still_supported_but_explicit(self):
        broker = make_broker(host='*')
        self.assertEqual('0.0.0.0', broker.host)

    def test_allow_commands_parsing(self):
        self.assertTrue(make_broker(allow_commands='1').allow_commands)
        self.assertTrue(make_broker(allow_commands='true').allow_commands)
        self.assertFalse(make_broker(allow_commands='0').allow_commands)

    def test_allowed_hosts_parsing(self):
        broker = make_broker(allowed_hosts='10.0.0.1, 10.0.0.2')
        self.assertEqual(['10.0.0.1', '10.0.0.2'], broker.allowed_hosts)

    def test_delivered_config_does_not_expose_all_interfaces(self):
        cfg_path = os.path.join(_MODULE_ROOT, 'etc', 'modules', 'livestatus.cfg')
        with open(cfg_path) as f:
            content = f.read()
        # The shipped configuration must listen on localhost only...
        self.assertIn('host            127.0.0.1', content)
        # ...and must not carry an active "host *" line.
        for line in content.splitlines():
            line = line.strip()
            if line.startswith('host'):
                self.assertNotIn('*', line.split(';')[0],
                                 'delivered config exposes all interfaces: %r' % line)


class TestUnixSocketPermissions(unittest.TestCase):

    def test_socket_created_0660_and_umask_restored(self):
        broker = object.__new__(LiveStatus_broker)
        broker.port = None
        broker.host = '127.0.0.1'
        broker.listeners = []
        with tempfile.TemporaryDirectory() as tmpdir:
            socket_path = os.path.join(tmpdir, 'live')
            broker.socket = socket_path
            # Read the current umask without changing it
            current_umask = os.umask(0)
            os.umask(current_umask)
            try:
                broker.create_listeners()
                # The process umask must be restored after the bind
                self.assertEqual(current_umask, os.umask(0))
                os.umask(current_umask)
                mode = stat.S_IMODE(os.stat(socket_path).st_mode)
                self.assertEqual(0o660, mode,
                                 'unix socket must not be world-writable')
            finally:
                for s in broker.listeners:
                    s.close()

    def test_socket_not_world_writable_with_permissive_initial_umask(self):
        # Even if the process starts with umask 0, the socket must be 0660
        broker = object.__new__(LiveStatus_broker)
        broker.port = None
        broker.host = '127.0.0.1'
        broker.listeners = []
        old_umask = os.umask(0)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                socket_path = os.path.join(tmpdir, 'live')
                broker.socket = socket_path
                broker.create_listeners()
                mode = stat.S_IMODE(os.stat(socket_path).st_mode)
                self.assertEqual(0o660, mode)
                # umask restored to the (permissive) initial value
                self.assertEqual(0, os.umask(0))
                os.umask(0)
        finally:
            os.umask(old_umask)
            for s in broker.listeners:
                s.close()


if __name__ == '__main__':
    unittest.main()

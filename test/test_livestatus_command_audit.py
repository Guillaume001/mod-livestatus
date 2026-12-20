#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Tests for audit F3 options B and C (mod-livestatus).

Option C -- audit log of every RECEIVED command: declared author +
client address + full command line, for accepted AND refused commands
(livestatus_client_thread._audit_log_commands, called from
handle_request before the accept/refuse gates).

Option B -- startup warnings when allow_commands is enabled:
- AuthUser is self-declared and is NOT an authentication (always);
- extra warning when the module listens on all interfaces (host=*).

Run: cd test && python test_livestatus_command_audit.py
"""

import logging
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock

_HERE = os.path.dirname(os.path.abspath(__file__))
_MODULE_ROOT = os.path.dirname(_HERE)
_MAIN_ROOT = os.path.abspath(os.path.join(_MODULE_ROOT, '..', '..'))
for _p in (_MAIN_ROOT, _MODULE_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from shinken.log import logger as shinken_logger
from shinken.objects.module import Module
from module.livestatus_client_thread import LiveStatusClientThread
from module.module import LiveStatus_broker

COMMAND_WITH_AUTH = ('COMMAND [1797771844] ADD_HOST_COMMENT;localhost;1;admin;hi\n'
                     'AuthUser: admin\n\n')
COMMAND_NO_AUTH = 'COMMAND [1797771844] SCHEDULE_HOST_CHECK;localhost;1797771844\n\n'
GET_REQUEST = 'GET hosts\nColumns: name\n\n'


class LogCapture(object):
    """Attach a capturing handler to the shinken logger.

    The audit log is emitted at INFO level; the shinken logger defaults
    to WARNING outside of a running daemon, so the capture temporarily
    raises the level to INFO (like daemon startup does from the ini
    log_level) and restores it on exit.
    """

    def __init__(self):
        self.records = []
        self._handler = logging.Handler()
        self._handler.emit = lambda record: self.records.append(record)
        self._old_level = None

    def __enter__(self):
        self._old_level = shinken_logger.level
        shinken_logger.setLevel(logging.INFO)
        shinken_logger.addHandler(self._handler)
        return self

    def __exit__(self, *args):
        shinken_logger.removeHandler(self._handler)
        if self._old_level is not None:
            shinken_logger.setLevel(self._old_level)

    def messages(self, levelname=None, contains=None):
        out = []
        for r in self.records:
            if levelname and r.levelname != levelname:
                continue
            msg = r.getMessage()
            if contains and contains not in msg:
                continue
            out.append(msg)
        return out


def make_client(address, allow_commands=True, allowed_hosts=None,
                require_authuser=False, default_command_author=''):
    """Minimal LiveStatusClientThread (no socket/thread init)."""
    client = object.__new__(LiveStatusClientThread)
    client.client_address = address
    client.livestatus_broker = SimpleNamespace(
        allow_commands=allow_commands,
        allowed_hosts=allowed_hosts or [],
        require_authuser=require_authuser,
        default_command_author=default_command_author,
    )
    client.livestatus = MagicMock()
    client.livestatus.handle_request.return_value = ('OK', False)
    client.send_response = MagicMock()
    client.logger = shinken_logger
    return client


def make_broker(**params):
    conf = {'module_name': 'livestatus', 'module_type': 'livestatus'}
    conf.update(params)
    return LiveStatus_broker(Module(conf))


class TestCommandAuditLog(unittest.TestCase):
    """F3 option C: every received COMMAND is audit-logged."""

    def test_command_with_declared_authuser(self):
        client = make_client(('127.0.0.1', 40000), allowed_hosts=['127.0.0.1'])
        with LogCapture() as cap:
            client.handle_request(COMMAND_WITH_AUTH)
        msgs = cap.messages(contains='[Livestatus Audit]')
        self.assertEqual(1, len(msgs))
        self.assertIn('author=admin', msgs[0])
        self.assertIn('127.0.0.1:40000', msgs[0])
        self.assertIn('ADD_HOST_COMMENT;localhost;1;admin;hi', msgs[0])

    def test_command_without_authuser_uses_default_author(self):
        client = make_client(('127.0.0.1', 40000), allowed_hosts=['127.0.0.1'],
                             default_command_author='operator')
        with LogCapture() as cap:
            client.handle_request(COMMAND_NO_AUTH)
        msgs = cap.messages(contains='[Livestatus Audit]')
        self.assertEqual(1, len(msgs))
        self.assertIn('author=operator', msgs[0])
        self.assertIn('SCHEDULE_HOST_CHECK;localhost', msgs[0])

    def test_command_without_authuser_no_default_logs_anonymous(self):
        client = make_client(('127.0.0.1', 40000), allowed_hosts=['127.0.0.1'])
        with LogCapture() as cap:
            client.handle_request(COMMAND_NO_AUTH)
        msgs = cap.messages(contains='[Livestatus Audit]')
        self.assertEqual(1, len(msgs))
        self.assertIn('author=anonymous', msgs[0])

    def test_refused_command_is_still_audit_logged(self):
        # An untrusted client is refused (403) but the received command
        # must still appear in the audit trail.
        client = make_client(('10.0.0.5', 40000), allowed_hosts=['127.0.0.1'])
        with LogCapture() as cap:
            client.handle_request(COMMAND_WITH_AUTH)
        client.livestatus.handle_request.assert_not_called()
        msgs = cap.messages(contains='[Livestatus Audit]')
        self.assertEqual(1, len(msgs),
                         'refused commands must still be audit-logged')
        self.assertIn('10.0.0.5:40000', msgs[0])
        self.assertIn('author=admin', msgs[0])

    def test_command_refused_when_allow_commands_off_is_logged(self):
        client = make_client(('127.0.0.1', 40000), allow_commands=False,
                            allowed_hosts=['127.0.0.1'])
        with LogCapture() as cap:
            client.handle_request(COMMAND_NO_AUTH)
        client.livestatus.handle_request.assert_not_called()
        msgs = cap.messages(contains='[Livestatus Audit]')
        self.assertEqual(1, len(msgs))

    def test_get_request_is_not_audit_logged(self):
        client = make_client(('127.0.0.1', 40000), allowed_hosts=['127.0.0.1'])
        with LogCapture() as cap:
            client.handle_request(GET_REQUEST)
        self.assertEqual([], cap.messages(contains='[Livestatus Audit]'))

    def test_unix_socket_client_address_in_audit_log(self):
        client = make_client('/var/lib/shinken/rw/live', allowed_hosts=[],
                             default_command_author='operator')
        with LogCapture() as cap:
            client.handle_request(COMMAND_NO_AUTH)
        msgs = cap.messages(contains='[Livestatus Audit]')
        self.assertEqual(1, len(msgs))
        self.assertIn('unix:/var/lib/shinken/rw/live', msgs[0])
        self.assertIn('author=operator', msgs[0])

    def test_multiple_commands_each_logged(self):
        request = ('COMMAND [1] SCHEDULE_HOST_CHECK;localhost;1\n'
                   'COMMAND [2] SCHEDULE_SVC_CHECK;localhost;ping;2\n'
                   'AuthUser: admin\n\n')
        client = make_client(('127.0.0.1', 40000), allowed_hosts=['127.0.0.1'])
        with LogCapture() as cap:
            client.handle_request(request)
        msgs = cap.messages(contains='[Livestatus Audit]')
        self.assertEqual(2, len(msgs))
        self.assertTrue(all('author=admin' in m for m in msgs))


class TestAllowCommandsStartupWarnings(unittest.TestCase):
    """F3 option B: startup warnings when allow_commands is enabled."""

    def test_allow_commands_warns_about_self_declared_authuser(self):
        with LogCapture() as cap:
            make_broker(allow_commands='1', allowed_hosts='127.0.0.1')
        msgs = cap.messages(levelname='WARNING', contains='SELF-DECLARED')
        self.assertTrue(msgs, 'expected the self-declared AuthUser warning')
        self.assertIn('127.0.0.1', msgs[0])

    def test_allow_commands_on_all_interfaces_extra_warning(self):
        with LogCapture() as cap:
            make_broker(allow_commands='1', host='*',
                        allowed_hosts='127.0.0.1')
        msgs = cap.messages(levelname='WARNING', contains='all interfaces')
        self.assertTrue(msgs, 'expected the all-interfaces warning')

    def test_allow_commands_without_allowed_hosts_keeps_fail_closed_warning(self):
        with LogCapture() as cap:
            make_broker(allow_commands='1')
        msgs = cap.messages(levelname='WARNING',
                            contains='neither allowed_hosts nor a unix socket')
        self.assertTrue(msgs, 'expected the fail-closed warning')

    def test_default_no_allow_commands_warning(self):
        with LogCapture() as cap:
            make_broker()
        msgs = cap.messages(levelname='WARNING', contains='SELF-DECLARED')
        self.assertEqual([], msgs,
                         'no allow_commands warning when commands are off')


if __name__ == '__main__':
    unittest.main()

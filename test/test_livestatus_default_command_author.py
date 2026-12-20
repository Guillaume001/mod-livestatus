#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Tests for the livestatus default_command_author option (Thruk force
check enablement, arbitrary by the user).

Context: frontends like Thruk never send an AuthUser header. With
allow_commands=1 their COMMAND lines were attributed to 'anonymous',
which the daemon-side enforce_command_authorization check refuses
fail-closed -- so the Thruk "force check" could not work while the
authorization enforcement was on.

The default_command_author module option names the contact to attribute
COMMAND lines to when (a) the client is trusted (allow_commands=1 AND
allowed_hosts match or local unix socket) and (b) no AuthUser header was
provided. An explicit AuthUser always keeps priority. Empty option (the
default) keeps the historical 'anonymous' attribution.

Covered:
- request level: LiveStatusRequest(default_command_author=...) transmits
  the fallback to the command query; authuser > default > 'anonymous';
- client thread level (end-to-end through handle_request with a REAL
  LiveStatus object): trusted client without AuthUser gets the default
  author on the ExternalCommand pushed to the return queue; explicit
  AuthUser wins; empty option -> 'anonymous'; untrusted client and
  allow_commands=0 are still refused (403) before any parsing;
- module level: the option is read from the module configuration.

Run: cd test && python test_livestatus_default_command_author.py
"""

import os
import sys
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

from shinken.external_command import ExternalCommand
from shinken.objects.module import Module
from module.livestatus_obj import LiveStatus
from module.livestatus_request import LiveStatusRequest
from module.livestatus_command_query import LiveStatusCommandQuery
from module.livestatus_client_thread import LiveStatusClientThread
from module.module import LiveStatus_broker

COMMAND_NO_AUTH = 'COMMAND [1797771844] SCHEDULE_HOST_CHECK;localhost;1797771844\n\n'
COMMAND_WITH_AUTH = ('COMMAND [1797771844] SCHEDULE_HOST_CHECK;localhost;1797771844\n'
                     'AuthUser: guest\n\n')


def make_request(data, default_command_author=''):
    """Build a LiveStatusRequest and run its REAL parse_input path."""
    request = LiveStatusRequest(
        data, datamgr=MagicMock(), query_cache=MagicMock(), db=MagicMock(),
        pnp_path='', return_queue=MagicMock(), counters=MagicMock(),
        default_command_author=default_command_author)
    request.parse_input(data)
    return request


def get_command_query(request):
    queries = [q for q in request.queries if isinstance(q, LiveStatusCommandQuery)]
    assert len(queries) == 1, 'expected exactly one command query, got %d' % len(queries)
    return queries[0]


def make_client(address, allow_commands=True, allowed_hosts=None,
                require_authuser=False, default_command_author=''):
    """LiveStatusClientThread with a REAL LiveStatus object behind it, so
    the full chain runs: client thread -> LiveStatus.handle_request ->
    LiveStatusRequest -> LiveStatusCommandQuery -> return_queue."""
    client = object.__new__(LiveStatusClientThread)
    client.client_address = address
    client.livestatus_broker = SimpleNamespace(
        allow_commands=allow_commands,
        allowed_hosts=allowed_hosts or [],
        require_authuser=require_authuser,
        default_command_author=default_command_author,
    )
    client.livestatus = LiveStatus(
        datamgr=MagicMock(), query_cache=MagicMock(), db=MagicMock(),
        pnp_path='', return_queue=MagicMock(), counters=MagicMock())
    client.send_response = MagicMock()
    return client


def get_pushed_command(client):
    """The ExternalCommand pushed to the return queue, or None."""
    put = client.livestatus.return_queue.put
    if not put.called:
        return None
    return put.call_args[0][0]


class TestDefaultCommandAuthorRequestLevel(unittest.TestCase):
    """LiveStatusRequest transmits the fallback to the command query."""

    def test_default_author_applied_when_no_authuser(self):
        request = make_request(COMMAND_NO_AUTH, default_command_author='thrukadmin')
        query = get_command_query(request)
        self.assertEqual('thrukadmin', query.default_command_author)
        query.launch_query()
        extcmd = query.return_queue.put.call_args[0][0]
        self.assertIsInstance(extcmd, ExternalCommand)
        self.assertEqual('thrukadmin', extcmd.author)

    def test_authuser_takes_priority_over_default(self):
        request = make_request(COMMAND_WITH_AUTH, default_command_author='thrukadmin')
        query = get_command_query(request)
        query.launch_query()
        extcmd = query.return_queue.put.call_args[0][0]
        self.assertEqual('guest', extcmd.author)

    def test_empty_default_keeps_anonymous(self):
        request = make_request(COMMAND_NO_AUTH, default_command_author='')
        query = get_command_query(request)
        query.launch_query()
        extcmd = query.return_queue.put.call_args[0][0]
        self.assertEqual('anonymous', extcmd.author)

    def test_request_without_default_param_keeps_anonymous(self):
        # Backward compatibility: LiveStatusRequest constructed the old
        # way (no default_command_author argument) behaves as before.
        request = LiveStatusRequest(
            COMMAND_NO_AUTH, datamgr=MagicMock(), query_cache=MagicMock(),
            db=MagicMock(), pnp_path='', return_queue=MagicMock(),
            counters=MagicMock())
        request.parse_input(COMMAND_NO_AUTH)
        query = get_command_query(request)
        query.launch_query()
        extcmd = query.return_queue.put.call_args[0][0]
        self.assertEqual('anonymous', extcmd.author)


class TestDefaultCommandAuthorClientThread(unittest.TestCase):
    """End-to-end through LiveStatusClientThread.handle_request."""

    def test_trusted_client_without_authuser_gets_default_author(self):
        client = make_client(('127.0.0.1', 40000), allowed_hosts=['127.0.0.1'],
                            default_command_author='thrukadmin')
        client.handle_request(COMMAND_NO_AUTH)
        extcmd = get_pushed_command(client)
        self.assertIsNotNone(extcmd, 'the command must reach the return queue')
        self.assertIsInstance(extcmd, ExternalCommand)
        self.assertEqual('thrukadmin', extcmd.author)

    def test_explicit_authuser_wins_over_default(self):
        client = make_client(('127.0.0.1', 40000), allowed_hosts=['127.0.0.1'],
                            default_command_author='thrukadmin')
        client.handle_request(COMMAND_WITH_AUTH)
        extcmd = get_pushed_command(client)
        self.assertIsNotNone(extcmd)
        self.assertEqual('guest', extcmd.author,
                         'an explicit AuthUser always takes priority')

    def test_empty_default_keeps_anonymous_attribution(self):
        client = make_client(('127.0.0.1', 40000), allowed_hosts=['127.0.0.1'],
                            default_command_author='')
        client.handle_request(COMMAND_NO_AUTH)
        extcmd = get_pushed_command(client)
        self.assertIsNotNone(extcmd)
        self.assertEqual('anonymous', extcmd.author)

    def test_untrusted_client_still_refused(self):
        # The default author must NEVER be applied to a client that is
        # not allowed to send commands in the first place.
        client = make_client(('10.0.0.5', 40000), allowed_hosts=['127.0.0.1'],
                            default_command_author='thrukadmin')
        client.handle_request(COMMAND_NO_AUTH)
        self.assertIsNone(get_pushed_command(client))
        output = ''.join(client.send_response.call_args[0][0])
        self.assertIn('external commands are not allowed', output)

    def test_allow_commands_disabled_still_refused(self):
        client = make_client(('127.0.0.1', 40000), allow_commands=False,
                            allowed_hosts=['127.0.0.1'],
                            default_command_author='thrukadmin')
        client.handle_request(COMMAND_NO_AUTH)
        self.assertIsNone(get_pushed_command(client))
        output = ''.join(client.send_response.call_args[0][0])
        self.assertIn('external commands are not allowed', output)

    def test_unix_socket_client_gets_default_author(self):
        # Unix socket clients are trusted through the socket permissions.
        client = make_client('/usr/local/shinken/var/rw/live',
                            allowed_hosts=[], default_command_author='thrukadmin')
        client.handle_request(COMMAND_NO_AUTH)
        extcmd = get_pushed_command(client)
        self.assertIsNotNone(extcmd)
        self.assertEqual('thrukadmin', extcmd.author)

    def test_get_request_unaffected(self):
        # A pure GET request must not trigger the default author logic.
        client = make_client(('127.0.0.1', 40000), allowed_hosts=['127.0.0.1'],
                            default_command_author='thrukadmin')
        client.livestatus.handle_request = MagicMock(return_value=('', False))
        client.handle_request('GET hosts\nColumns: name\n\n')
        # handle_request called WITHOUT the default author for a GET
        _, kwargs = client.livestatus.handle_request.call_args
        self.assertEqual('', kwargs.get('default_command_author', ''))


class TestDefaultCommandAuthorModuleConf(unittest.TestCase):
    """The option is read from the module configuration."""

    def make_broker(self, **params):
        conf = {'module_name': 'livestatus', 'module_type': 'livestatus'}
        conf.update(params)
        return LiveStatus_broker(Module(conf))

    def test_default_is_empty(self):
        broker = self.make_broker()
        self.assertEqual('', broker.default_command_author)

    def test_option_is_read(self):
        broker = self.make_broker(default_command_author='thrukadmin')
        self.assertEqual('thrukadmin', broker.default_command_author)

    def test_whitespace_is_stripped(self):
        broker = self.make_broker(default_command_author='  thrukadmin  ')
        self.assertEqual('thrukadmin', broker.default_command_author)


if __name__ == '__main__':
    unittest.main()

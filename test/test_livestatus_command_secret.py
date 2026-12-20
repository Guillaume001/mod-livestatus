#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Tests for audit F3 option A (mod-livestatus): shared secret required
in COMMAND lines (OPT-IN, default 0 for Thruk compatibility).

When require_command_secret=1, every COMMAND request must carry the
inter-daemon shared token in an 'X-Shinken-Token:' line (same secret
file as the inter-daemon HTTP authentication, shinken/misc/sharedsecret
.py). The token is VERIFIED (hmac.compare_digest) -- unlike the
self-declared AuthUser it is a real authentication of the submitter.
Missing or wrong token -> 403 + WARNING with the client address.
Fail-closed: no loaded secret -> every COMMAND refused.

Also covers: the token line is a transport header, NOT a query line
(livestatus_request.parse_input keeps it out of query_cmds so it never
creates a bogus LiveStatusQuery).

Run: cd test && python test_livestatus_command_secret.py
"""

import hmac
import logging
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

_HERE = os.path.dirname(os.path.abspath(__file__))
_MODULE_ROOT = os.path.dirname(_HERE)
_MAIN_ROOT = os.path.abspath(os.path.join(_MODULE_ROOT, '..', '..'))
for _p in (_MAIN_ROOT, _MODULE_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from shinken.log import logger as shinken_logger
from shinken.misc.sharedsecret import HEADER_NAME
from module.livestatus_client_thread import LiveStatusClientThread
from module.livestatus_request import LiveStatusRequest
from module.livestatus_command_query import LiveStatusCommandQuery
from module.livestatus_query import LiveStatusQuery

SECRET = 'unit-test-shared-secret-0123456789abcdef'
COMMAND = 'COMMAND [1797771844] SCHEDULE_HOST_CHECK;localhost;1797771844\n\n'
COMMAND_WITH_TOKEN = ('COMMAND [1797771844] SCHEDULE_HOST_CHECK;localhost;1797771844\n'
                      '%s: %s\n\n' % (HEADER_NAME, SECRET))
COMMAND_WITH_WRONG_TOKEN = ('COMMAND [1797771844] SCHEDULE_HOST_CHECK;localhost;1797771844\n'
                            '%s: wrong-token\n\n' % HEADER_NAME)


class LogCapture(object):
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


def make_client(address, require_command_secret=False, command_secret='',
                allow_commands=True, allowed_hosts=None):
    """Minimal LiveStatusClientThread (no socket/thread init)."""
    client = object.__new__(LiveStatusClientThread)
    client.client_address = address
    client.livestatus_broker = SimpleNamespace(
        allow_commands=allow_commands,
        allowed_hosts=allowed_hosts or ['127.0.0.1'],
        require_authuser=False,
        default_command_author='',
        require_command_secret=require_command_secret,
        command_secret=command_secret,
    )
    client.livestatus = MagicMock()
    client.livestatus.handle_request.return_value = ('OK', False)
    client.send_response = MagicMock()
    client.logger = shinken_logger
    return client


def make_request(data):
    """Build a LiveStatusRequest and run its REAL parse_input path."""
    request = LiveStatusRequest(
        data, datamgr=MagicMock(), query_cache=MagicMock(), db=MagicMock(),
        pnp_path='', return_queue=MagicMock(), counters=MagicMock())
    request.parse_input(data)
    return request


class TestCommandSecretGate(unittest.TestCase):

    def test_option_disabled_default_unchanged_behavior(self):
        # Default (opt-in off): a COMMAND without any token line is
        # processed exactly like before.
        client = make_client(('127.0.0.1', 40000))
        client.handle_request(COMMAND)
        self.assertTrue(client.livestatus.handle_request.called,
                        'option disabled: behavior must be unchanged')

    def test_correct_token_accepted(self):
        client = make_client(('127.0.0.1', 40000),
                             require_command_secret=True,
                             command_secret=SECRET)
        client.handle_request(COMMAND_WITH_TOKEN)
        self.assertTrue(client.livestatus.handle_request.called)
        # The normal response is sent ('OK'), not an error response.
        sent = str(client.send_response.call_args[0][0])
        self.assertNotIn('Permission denied', sent)

    def test_missing_token_refused_403_with_ip_warning(self):
        client = make_client(('127.0.0.1', 40000),
                             require_command_secret=True,
                             command_secret=SECRET)
        with LogCapture() as cap:
            client.handle_request(COMMAND)
        self.assertFalse(client.livestatus.handle_request.called,
                         'the command must never reach the query engine')
        self.assertTrue(client.send_response.called)
        response = str(client.send_response.call_args[0][0])
        self.assertIn('Permission denied', response)
        self.assertIn('shared secret', response)
        warnings = cap.messages(levelname='WARNING',
                                contains='shared secret')
        self.assertTrue(warnings, 'refusal must be logged (WARNING)')
        self.assertIn('127.0.0.1:40000', warnings[0])

    def test_wrong_token_refused_403(self):
        client = make_client(('127.0.0.1', 40000),
                             require_command_secret=True,
                             command_secret=SECRET)
        with LogCapture() as cap:
            client.handle_request(COMMAND_WITH_WRONG_TOKEN)
        self.assertFalse(client.livestatus.handle_request.called)
        response = str(client.send_response.call_args[0][0])
        self.assertIn('Permission denied', response)
        self.assertTrue(cap.messages(levelname='WARNING',
                                     contains='shared secret'))

    def test_no_loaded_secret_fail_closed(self):
        # require_command_secret=1 but the broker loaded no secret:
        # every COMMAND is refused, even with a presented token.
        client = make_client(('127.0.0.1', 40000),
                             require_command_secret=True,
                             command_secret='')
        client.handle_request(COMMAND_WITH_TOKEN)
        self.assertFalse(client.livestatus.handle_request.called)
        response = str(client.send_response.call_args[0][0])
        self.assertIn('Permission denied', response)

    def test_get_queries_unaffected_by_option(self):
        # The secret gate only applies to COMMAND lines: plain GET
        # queries keep working without any token.
        client = make_client(('127.0.0.1', 40000),
                             require_command_secret=True,
                             command_secret=SECRET)
        client.handle_request('GET hosts\nColumns: name\n\n')
        self.assertTrue(client.livestatus.handle_request.called)

    def test_compare_digest_is_used(self):
        client = make_client(('127.0.0.1', 40000),
                             require_command_secret=True,
                             command_secret=SECRET)
        with patch('hmac.compare_digest',
                   wraps=hmac.compare_digest) as spy:
            client.handle_request(COMMAND_WITH_TOKEN)
        self.assertTrue(spy.called,
                        'the token comparison must be constant-time')


class TestTokenLineIsNotAQueryLine(unittest.TestCase):

    def test_token_line_creates_no_bogus_query(self):
        request = make_request(COMMAND_WITH_TOKEN)
        command_queries = [q for q in request.queries
                           if isinstance(q, LiveStatusCommandQuery)]
        plain_queries = [q for q in request.queries
                         if isinstance(q, LiveStatusQuery)
                         and not isinstance(q, LiveStatusCommandQuery)]
        self.assertEqual(1, len(command_queries))
        self.assertEqual(0, len(plain_queries),
                         'the X-Shinken-Token line must not create a '
                         'bogus LiveStatusQuery')

    def test_token_line_extracted_by_client_thread_helper(self):
        presented = LiveStatusClientThread._request_token(COMMAND_WITH_TOKEN)
        self.assertEqual(SECRET, presented)
        self.assertIsNone(LiveStatusClientThread._request_token(COMMAND))


if __name__ == '__main__':
    unittest.main()

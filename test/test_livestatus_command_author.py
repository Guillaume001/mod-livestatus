#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Security regression tests for the livestatus COMMAND submitter identity
(coupling with the daemon-side enforce_command_authorization check,
audit finding "extcmd-resolve-command-no-author-authz").

CRITICAL: these tests go through the REAL request path
(LiveStatusRequest.parse_input -> LiveStatusCommandQuery), not a direct
call to the query's parse_input. The previous version of this test called
the query parser directly, which bypassed the request-level line splitting
and hid the bug where the AuthUser line never reached the command query
(author was always 'anonymous').

Covered:
- a COMMAND request carrying "AuthUser: <name>" attaches that name as the
  ExternalCommand author (through LiveStatusRequest);
- a COMMAND request WITHOUT AuthUser attaches 'anonymous' (never None), so
  the daemon-side check fails closed on anonymous submissions;
- the AuthUser line still reaches GET queries (unchanged behavior);
- the author attribute survives serialize/deserialize (it travels
  broker -> arbiter -> scheduler through pickled satellite links).

Run: cd test && python test_livestatus_command_author.py
"""

import os
import sys
import unittest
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
from shinken.serializer import serialize, deserialize
from module.livestatus_request import LiveStatusRequest
from module.livestatus_command_query import LiveStatusCommandQuery
from module.livestatus_query import LiveStatusQuery


def make_request(data):
    """Build a LiveStatusRequest and run its REAL parse_input path."""
    request = LiveStatusRequest(
        data, datamgr=MagicMock(), query_cache=MagicMock(), db=MagicMock(),
        pnp_path='', return_queue=MagicMock(), counters=MagicMock())
    request.parse_input(data)
    return request


def get_command_query(request):
    """Extract the (single) command query created by the request parser."""
    queries = [q for q in request.queries if isinstance(q, LiveStatusCommandQuery)]
    assert len(queries) == 1, 'expected exactly one command query, got %d' % len(queries)
    return queries[0]


class TestLiveStatusCommandAuthorRealPath(unittest.TestCase):
    """Tests through LiveStatusRequest.parse_input (the real path)."""

    def test_authuser_attached_as_author_via_request_parser(self):
        request = make_request(
            'COMMAND [1797771844] ADD_HOST_COMMENT;localhost;1;audit;test\n'
            'AuthUser: john\n\n')
        query = get_command_query(request)
        self.assertEqual('john', query.authuser)
        query.launch_query()
        extcmd = query.return_queue.put.call_args[0][0]
        self.assertIsInstance(extcmd, ExternalCommand)
        self.assertEqual('john', extcmd.author)

    def test_authuser_colon_without_space_via_request_parser(self):
        # Tools like NagVis send KEYWORD:option without a space.
        request = make_request(
            'COMMAND [1797771844] ADD_HOST_COMMENT;localhost;1;audit;test\n'
            'AuthUser:john\n\n')
        query = get_command_query(request)
        self.assertEqual('john', query.authuser)

    def test_anonymous_author_when_no_authuser_via_request_parser(self):
        request = make_request('COMMAND [1797771844] ADD_HOST_COMMENT;localhost;1;audit;test\n\n')
        query = get_command_query(request)
        self.assertIsNone(query.authuser)
        query.launch_query()
        extcmd = query.return_queue.put.call_args[0][0]
        # Never None: the daemon-side enforcement must fail closed on
        # anonymous submissions, not treat them as internal commands.
        self.assertEqual('anonymous', extcmd.author)

    def test_authuser_still_reaches_get_queries(self):
        # Unchanged behavior: the AuthUser line must still feed the GET
        # query (contact scoping) when the request mixes COMMAND and GET.
        # Note: LiveStatusQuery only honors AuthUser once the table is known,
        # so the GET line comes first (realistic client order).
        request = make_request(
            'GET hosts\n'
            'AuthUser: john\n'
            'Columns: name\n'
            'COMMAND [1797771844] ADD_HOST_COMMENT;localhost;1;audit;test\n\n')
        get_queries = [q for q in request.queries
                       if isinstance(q, LiveStatusQuery)
                       and not isinstance(q, LiveStatusCommandQuery)]
        self.assertEqual(1, len(get_queries))
        self.assertEqual('john', get_queries[0].authuser)

    def test_multiple_commands_share_the_authuser(self):
        request = make_request(
            'COMMAND [1797771844] ADD_HOST_COMMENT;localhost;1;a;c1\n'
            'COMMAND [1797771845] ADD_HOST_COMMENT;localhost;1;a;c2\n'
            'AuthUser: john\n\n')
        queries = [q for q in request.queries if isinstance(q, LiveStatusCommandQuery)]
        self.assertEqual(2, len(queries))
        for query in queries:
            self.assertEqual('john', query.authuser)


class TestLiveStatusCommandAuthorSerialization(unittest.TestCase):

    def test_author_survives_serialization(self):
        # The ExternalCommand travels broker -> arbiter -> scheduler
        # through pickled satellite links: the author must survive.
        cmd = ExternalCommand('[123] ADD_HOST_COMMENT;h;1;a;c', author='john')
        clone = deserialize(serialize(cmd))
        self.assertEqual('john', clone.author)
        self.assertEqual(cmd.cmd_line, clone.cmd_line)

    def test_legacy_external_command_still_deserializes(self):
        # Commands pickled WITHOUT the author attribute (old brokers
        # during a rolling upgrade) must still load: author defaults
        # to None (internal) via getattr in resolve_command.
        cmd = ExternalCommand('[123] ADD_HOST_COMMENT;h;1;a;c')
        del cmd.author
        clone = deserialize(serialize(cmd))
        self.assertFalse(hasattr(clone, 'author'))
        # resolve_command reads it with getattr(excmd, 'author', None):
        # a legacy command without the attribute is treated as internal.
        self.assertIsNone(getattr(clone, 'author', None))


if __name__ == '__main__':
    unittest.main()

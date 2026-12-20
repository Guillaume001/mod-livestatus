#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Security regression tests for the livestatus COMMAND submitter identity
(coupling with the daemon-side enforce_command_authorization check,
audit finding "extcmd-resolve-command-no-author-authz"):

- a COMMAND request carrying "AuthUser: <name>" attaches that name as
  the ExternalCommand author;
- a COMMAND request WITHOUT AuthUser attaches 'anonymous' (never None),
  so the daemon-side check fails closed on anonymous submissions
  instead of treating them as internal/system commands;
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
from module.livestatus_command_query import LiveStatusCommandQuery


def make_query(request):
    query = LiveStatusCommandQuery(
        datamgr=MagicMock(), query_cache=MagicMock(), db=MagicMock(),
        pnp_path='', return_queue=MagicMock(), counters=MagicMock())
    query.parse_input(request)
    return query


class TestLiveStatusCommandAuthor(unittest.TestCase):

    def test_authuser_attached_as_author(self):
        query = make_query(
            'COMMAND [1797771844] ADD_HOST_COMMENT;localhost;1;audit;test\n'
            'AuthUser: john\n\n')
        self.assertEqual('john', query.authuser)
        query.launch_query()
        extcmd = query.return_queue.put.call_args[0][0]
        self.assertIsInstance(extcmd, ExternalCommand)
        self.assertEqual('john', extcmd.author)

    def test_authuser_colon_without_space(self):
        # Tools like NagVis send KEYWORD:option without a space.
        query = make_query(
            'COMMAND [1797771844] ADD_HOST_COMMENT;localhost;1;audit;test\n'
            'AuthUser:john\n\n')
        self.assertEqual('john', query.authuser)

    def test_anonymous_author_when_no_authuser(self):
        query = make_query('COMMAND [1797771844] ADD_HOST_COMMENT;localhost;1;audit;test\n\n')
        self.assertIsNone(query.authuser)
        query.launch_query()
        extcmd = query.return_queue.put.call_args[0][0]
        # Never None: the daemon-side enforcement must fail closed on
        # anonymous submissions, not treat them as internal commands.
        self.assertEqual('anonymous', extcmd.author)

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

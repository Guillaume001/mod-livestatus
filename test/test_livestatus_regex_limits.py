#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Security regression tests for the livestatus regex filter hardening
(audit finding "livestatus-filter-regex-redos"):

- catastrophic patterns with nested quantifiers ((a+)+, (a*)*, (\\w+)+$)
  are REJECTED at filter construction time (400), in bounded time;
- over-long patterns (> 128 chars) are rejected (400);
- invalid regexes are rejected (400) instead of surfacing as a
  misleading "no such column" (450);
- legitimate patterns still work and match items;
- the pattern is compiled ONCE per query (not once per iterated item).

Self-contained: builds LiveStatusQuery objects without a broker.
"""

import os
import re
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

_HERE = os.path.dirname(os.path.abspath(__file__))
_MODULE_ROOT = os.path.dirname(_HERE)
_MAIN_ROOT = os.path.abspath(os.path.join(_MODULE_ROOT, '..', '..'))
for _p in (_MAIN_ROOT, _MODULE_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from module.livestatus_query import (LiveStatusQuery, MAX_REGEX_LENGTH,
                                     validate_regex_reference)
from module.livestatus_query_error import LiveStatusQueryError


def make_query(table='hosts'):
    query = object.__new__(LiveStatusQuery)
    query.table = table
    query.metainfo = SimpleNamespace(query_hints={'target': None})
    query.datamgr = SimpleNamespace(rg=SimpleNamespace())
    return query


def make_item(name):
    """Fake item whose lsm_name attribute getter returns name."""
    item = MagicMock()
    item.lsm_name = lambda query: name
    return item


class TestRegexValidation(unittest.TestCase):

    def test_catastrophic_nested_quantifier_rejected_fast(self):
        query = make_query()
        t0 = time.time()
        with self.assertRaises(LiveStatusQueryError) as ctx:
            query.make_filter('~', 'name', '(a+)+$')
        self.assertLess(time.time() - t0, 1.0,
                        'catastrophic pattern must be rejected immediately')
        self.assertEqual(400, ctx.exception.args[0])

    def test_nested_quantifier_variants_rejected(self):
        query = make_query()
        for pattern in ('(a+)+$', '(a*)*', r'(\w+)+$', '(a+)+b', '(a|aa+)+$'):
            with self.assertRaises(LiveStatusQueryError,
                                   msg='pattern %r must be rejected' % pattern):
                query.make_filter('~', 'name', pattern)
        # Documented limitation: overlapping-alternation patterns like
        # (ab|a)+$ are NOT detected by the nested-quantifier heuristic.
        # Covering them would require an evaluation budget/timeout
        # (option d), left for arbitration.

    def test_nested_quantifier_rejected_nocase_and_negated(self):
        query = make_query()
        for operator in ('~~', '!~', '!~~'):
            with self.assertRaises(LiveStatusQueryError,
                                   msg='operator %r must reject' % operator):
                query.make_filter(operator, 'name', '(a+)+$')

    def test_overlong_pattern_rejected(self):
        query = make_query()
        with self.assertRaises(LiveStatusQueryError) as ctx:
            query.make_filter('~', 'name', 'a' * (MAX_REGEX_LENGTH + 1))
        self.assertEqual(400, ctx.exception.args[0])

    def test_max_length_pattern_accepted(self):
        query = make_query()
        # Exactly at the limit: accepted (a plain literal, no nesting).
        filt = query.make_filter('~', 'name', 'a' * MAX_REGEX_LENGTH)
        self.assertTrue(callable(filt))

    def test_invalid_regex_rejected_with_400(self):
        query = make_query()
        with self.assertRaises(LiveStatusQueryError) as ctx:
            query.make_filter('~', 'name', '([')
        self.assertEqual(400, ctx.exception.args[0])

    def test_validate_regex_reference_none_passthrough(self):
        self.assertIsNone(validate_regex_reference(None))


class TestLegitimateRegexStillWorks(unittest.TestCase):

    def test_legitimate_pattern_matches(self):
        query = make_query()
        filt = query.make_filter('~', 'name', '^web')
        self.assertTrue(filt(make_item('web-server-01')))
        self.assertFalse(filt(make_item('db-server-01')))

    def test_legitimate_nocase_pattern_matches(self):
        query = make_query()
        filt = query.make_filter('~~', 'name', '^WEB')
        self.assertTrue(filt(make_item('web-server-01')))

    def test_legitimate_pattern_with_groups_and_alternation(self):
        # Groups and alternation WITHOUT nested quantifiers are fine.
        query = make_query()
        filt = query.make_filter('~', 'name', '^(web|db)-[a-z]+[0-9]+$')
        self.assertTrue(filt(make_item('web-prod1')))
        self.assertTrue(filt(make_item('db-prod2')))
        self.assertFalse(filt(make_item('lb-prod1')))

    def test_quantified_group_alone_is_allowed(self):
        # (a+) alone is linear: only NESTED quantifiers are rejected.
        query = make_query()
        filt = query.make_filter('~', 'name', 'a+')
        self.assertTrue(filt(make_item('aaa')))

    def test_negated_match_operator(self):
        query = make_query()
        filt = query.make_filter('!~', 'name', '^web')
        self.assertFalse(filt(make_item('web-01')))
        self.assertTrue(filt(make_item('db-01')))


class TestCompileOncePerQuery(unittest.TestCase):

    def test_regex_compiled_once_not_per_item(self):
        query = make_query()
        from module import livestatus_query as lq
        real_compile = lq.compile_filter_pattern
        calls = []

        def counting_compile(*args, **kwargs):
            calls.append(args)
            return real_compile(*args, **kwargs)

        with patch('module.livestatus_query.compile_filter_pattern',
                   side_effect=counting_compile):
            filt = query.make_filter('~', 'name', '^web')
            # Filter several items: no additional compilation may happen.
            for name in ('web-01', 'web-02', 'db-01', 'web-03'):
                filt(make_item(name))
        # Exactly one compilation for the query pattern (the patch also
        # counts nothing else since make_filter only compiles the reference).
        self.assertEqual(1, len(calls),
                         'pattern must be compiled once per query, got %d' % len(calls))


if __name__ == '__main__':
    unittest.main()

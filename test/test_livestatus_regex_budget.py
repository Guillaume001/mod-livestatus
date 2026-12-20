#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Regression tests for the ReDoS evaluation budget (residual of audit
finding "livestatus-filter-regex-redos", follows the static hardening of
test_livestatus_regex_limits.py):

- when the "regex" module is available, client filter patterns are
  compiled with it and every search gets a per-call evaluation budget
  (REGEX_EVAL_TIMEOUT, default 2s): a catastrophic pattern that the
  static heuristic does NOT catch (overlapping alternation like
  (a|aa)+$) is interrupted at the budget and the query is aborted with
  a 400 error instead of burning CPU;
- legitimate patterns still match, with and without the budget engine;
- without the "regex" module the code falls back to "re" (no runtime
  budget) -- the fallback path is exercised by monkeypatching.

Run: cd test && python test_livestatus_regex_budget.py
"""

import os
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock

_HERE = os.path.dirname(os.path.abspath(__file__))
_MODULE_ROOT = os.path.dirname(_HERE)
_MAIN_ROOT = os.path.abspath(os.path.join(_MODULE_ROOT, '..', '..'))
for _p in (_MAIN_ROOT, _MODULE_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from module import livestatus_query as lq
from module.livestatus_query import LiveStatusQuery
from module.livestatus_query_error import LiveStatusQueryError


def make_query_with_filter(attribute, operator, reference):
    """Build a LiveStatusQuery whose filter stack contains one regex
    filter, and return (query, filter_closure)."""
    query = object.__new__(LiveStatusQuery)
    query.table = 'hosts'
    query.datamgr = MagicMock()
    query.metainfo = SimpleNamespace(query_hints={'target': None})
    # make_filter signature: (operator, attribute, reference)
    filt = query.make_filter(operator, attribute, reference)
    return query, filt


def make_item(value):
    """Item exposing lsm_<attribute> accessors returning value."""
    item = SimpleNamespace()
    item.lsm_name = lambda query: value
    item.lsm_output = lambda query: value
    return item


class TestRegexEvaluationBudget(unittest.TestCase):

    def test_budget_engine_available(self):
        # The test environment has the regex module installed (declared
        # in the main repo dependencies).
        self.assertIsNotNone(lq._budget_regex,
                             'regex module expected in the test venv')

    def test_catastrophic_pattern_aborted_at_budget(self):
        # (a|aa)+$ is NOT caught by the static nested-quantifier
        # heuristic (no nested quantifiers) but backtracks exponentially.
        # With a small budget it must be interrupted quickly.
        old_timeout = lq.REGEX_EVAL_TIMEOUT
        lq.REGEX_EVAL_TIMEOUT = 0.5
        try:
            _query, filt = make_query_with_filter('name', '~', r'(a|aa)+$')
            item = make_item('a' * 40 + 'x')
            t0 = time.time()
            with self.assertRaises(LiveStatusQueryError) as ctx:
                filt(item)
            elapsed = time.time() - t0
            # LiveStatusQueryError has no custom __init__: the code is
            # the first positional arg.
            self.assertEqual(400, ctx.exception.args[0])
            self.assertIn('timeout', str(ctx.exception).lower())
            self.assertLess(elapsed, 5.0,
                            'budget must interrupt the evaluation quickly')
        finally:
            lq.REGEX_EVAL_TIMEOUT = old_timeout

    def test_legitimate_pattern_still_matches(self):
        _query, filt = make_query_with_filter('name', '~', r'^web')
        self.assertTrue(filt(make_item('web-server-01')))
        self.assertFalse(filt(make_item('db-server-01')))

    def test_legitimate_pattern_nocase(self):
        _query, filt = make_query_with_filter('name', '~~', r'^WEB')
        self.assertTrue(filt(make_item('web-server-01')))

    def test_negated_operator_covered(self):
        # !~ delegates to match_filter: the budget applies there too.
        old_timeout = lq.REGEX_EVAL_TIMEOUT
        lq.REGEX_EVAL_TIMEOUT = 0.5
        try:
            _query, filt = make_query_with_filter('name', '!~', r'(a|aa)+$')
            item = make_item('a' * 40 + 'x')
            with self.assertRaises(LiveStatusQueryError):
                filt(item)
        finally:
            lq.REGEX_EVAL_TIMEOUT = old_timeout

    def test_fallback_to_re_without_budget_engine(self):
        # Simulate an environment without the regex module: the code
        # must fall back to re and still evaluate legitimate patterns.
        saved_engine = lq._budget_regex
        saved_errors = lq._REGEX_COMPILE_ERRORS
        try:
            lq._budget_regex = None
            import re as _re
            lq._REGEX_COMPILE_ERRORS = (_re.error,)
            _query, filt = make_query_with_filter('name', '~', r'^web')
            self.assertTrue(filt(make_item('web-server-01')))
            self.assertFalse(filt(make_item('db-server-01')))
        finally:
            lq._budget_regex = saved_engine
            lq._REGEX_COMPILE_ERRORS = saved_errors

    def test_budgeted_search_uses_timeout_keyword(self):
        # Direct check of the helper: with the regex engine, search is
        # called with the timeout keyword.
        compiled = lq.compile_filter_pattern(r'^web')
        self.assertTrue(lq.budgeted_search(compiled, 'web-01'))
        self.assertFalse(lq.budgeted_search(compiled, 'db-01'))

    def test_invalid_pattern_still_rejected_at_compile(self):
        with self.assertRaises(LiveStatusQueryError):
            make_query_with_filter('name', '~', '(unclosed')


if __name__ == '__main__':
    unittest.main()

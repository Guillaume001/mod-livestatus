#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Security regression tests for the livestatus require_authuser option
(audit finding "mod-livestatus/authuser-unverified"):

- with require_authuser=1, a query WITHOUT an AuthUser header is refused
  (403) before any parsing, while a query WITH AuthUser is processed;
- with the default (require_authuser=0), anonymous queries keep working
  (compatibility with monitoring scripts);
- the COMMAND refusal (allow_commands) still takes precedence;
- downtimes/comments (get_list_livedata) are iterated through
  __itersorted__ with the query hints, so a declared AuthUser only sees
  the downtimes/comments of his own hosts/services.

Self-contained (no socket, no broker): mirrors the make_client pattern of
test_livestatus_command_security.py.
"""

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

from module.livestatus_client_thread import LiveStatusClientThread
from module.livestatus_query import LiveStatusQuery
from module.livestatus_query_error import LiveStatusQueryError

GET_NO_AUTH = 'GET hosts\nColumns: name\n\n'
GET_WITH_AUTH = 'GET hosts\nColumns: name\nAuthUser: contactA\n\n'
COMMAND_REQUEST = 'COMMAND [1797771844] ADD_HOST_COMMENT;localhost;1;audit;test\n\n'


def make_client(address, require_authuser=False, allow_commands=False,
                allowed_hosts=None):
    """Minimal LiveStatusClientThread, without socket/thread init."""
    client = object.__new__(LiveStatusClientThread)
    client.client_address = address
    client.livestatus_broker = SimpleNamespace(
        require_authuser=require_authuser,
        allow_commands=allow_commands,
        allowed_hosts=allowed_hosts or [],
    )
    client.livestatus = MagicMock()
    client.livestatus.handle_request.return_value = ('OK', False)
    client.send_response = MagicMock()
    return client


class TestRequireAuthuser(unittest.TestCase):

    def test_anonymous_refused_when_required(self):
        client = make_client(('127.0.0.1', 40000), require_authuser=True)
        client.handle_request(GET_NO_AUTH)
        client.livestatus.handle_request.assert_not_called()
        client.send_response.assert_called_once()
        output = ''.join(client.send_response.call_args[0][0])
        self.assertIn('Permission denied', output)
        self.assertIn('AuthUser header required', output)

    def test_authuser_query_allowed_when_required(self):
        client = make_client(('127.0.0.1', 40000), require_authuser=True)
        client.handle_request(GET_WITH_AUTH)
        client.livestatus.handle_request.assert_called_once()

    def test_anonymous_allowed_by_default(self):
        # Compatibility: require_authuser defaults to 0.
        client = make_client(('127.0.0.1', 40000))
        client.handle_request(GET_NO_AUTH)
        client.livestatus.handle_request.assert_called_once()

    def test_command_refusal_takes_precedence(self):
        # Even with require_authuser, a COMMAND from a non-allowed client is
        # refused with the commands message, not the AuthUser one.
        client = make_client(('10.0.0.5', 40000), require_authuser=True,
                             allow_commands=False)
        client.handle_request(COMMAND_REQUEST)
        client.livestatus.handle_request.assert_not_called()
        output = ''.join(client.send_response.call_args[0][0])
        self.assertIn('external commands are not allowed', output)

    def test_authuser_detection_ignores_lookalikes(self):
        self.assertFalse(
            LiveStatusClientThread._request_has_authuser('GET hosts\nColumns: name\n\n'))
        self.assertFalse(
            LiveStatusClientThread._request_has_authuser('GET hosts\nXAuthUser: bob\n\n'))
        self.assertTrue(
            LiveStatusClientThread._request_has_authuser('GET hosts\nAuthUser: bob\n\n'))
        self.assertTrue(
            LiveStatusClientThread._request_has_authuser('GET hosts\nAuthUser:bob\n\n'))


class TestListLivedataContactScoping(unittest.TestCase):
    """get_list_livedata must iterate hosts/services through __itersorted__
    with the query hints (contact scoping for downtimes/comments)."""

    def _make_query(self):
        query = object.__new__(LiveStatusQuery)
        query.table = 'downtimes'
        query.metainfo = SimpleNamespace(query_hints={'target': None,
                                                      'authuser': 'contactA'})
        # SimpleNamespace rather than MagicMock: mock blocks dunder names.
        hosts = SimpleNamespace(__itersorted__=MagicMock(return_value=iter([])))
        services = SimpleNamespace(__itersorted__=MagicMock(return_value=iter([])))
        query.datamgr = SimpleNamespace(rg=SimpleNamespace(hosts=hosts,
                                                           services=services))
        return query

    def test_list_livedata_passes_hints(self):
        query = self._make_query()
        cs = SimpleNamespace(without_filter=True, filter_func=lambda x: True)
        query.get_list_livedata(cs)
        query.datamgr.rg.hosts.__itersorted__.assert_called_once_with(
            query.metainfo.query_hints)
        query.datamgr.rg.services.__itersorted__.assert_called_once_with(
            query.metainfo.query_hints)

    def test_list_livedata_collects_from_iterated_items(self):
        query = self._make_query()
        host = MagicMock()
        host.downtimes = ['dt1']
        query.datamgr.rg.hosts.__itersorted__.return_value = iter([host])
        query.datamgr.rg.services.__itersorted__.return_value = iter([])
        cs = SimpleNamespace(without_filter=True, filter_func=lambda x: True)
        res = query.get_list_livedata(cs)
        self.assertEqual(['dt1'], res)


if __name__ == '__main__':
    unittest.main()

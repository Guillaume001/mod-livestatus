# -*- coding: utf-8 -*-

from __future__ import unicode_literals, print_function, absolute_import

import time
import socket
import threading
import errno
import select
import copy
import traceback

from shinken.log import logger

from .livestatus_obj import LiveStatus
from .livestatus_response import LiveStatusListResponse
from .livestatus_query_error import LiveStatusQueryError
from .livestatus_response import LiveStatusResponse

#############################################################################

RECV_SIZE = 8192

#############################################################################

class LiveStatusClientError(Exception):
    pass

class Error:

    class ClientError(LiveStatusClientError):
        pass
    class ClientReadError(LiveStatusClientError):
        pass
    class ClientWriteError(LiveStatusClientError):
        pass
    class ClientTimeout(LiveStatusClientError):
        pass
    class ClientLeft(LiveStatusClientError):
        ''' When we try to read a request from the client but it has closed its connection '''

    class Interrupted(LiveStatusClientError):
        pass

    client_error = ClientError('Error on communication channel')
    client_left = ClientLeft('Client closed connection')
    interrupted = Interrupted('interrupted')

#############################################################################

class LiveStatusClientThread(threading.Thread):
    ''' A LiveStatus Client Thread will handle a full LS client connection.
    '''
    def __init__(self, client_sock, client_address, livestatus_broker):
        '''
        :param client_sock: The socket instance of the client.
        :param client_address:  The address of the client.
        :param livestatus_broker:
        :type livestatus_broker: .livestatus_broker.LiveStatus_broker
        '''
        super(LiveStatusClientThread, self).__init__()
        self.client_sock = client_sock
        self.client_address = client_address
        broker = self.livestatus_broker = livestatus_broker
        broker_db = copy.copy(broker.db)
        broker_db.max_logs_age = 0
        self.livestatus = LiveStatus(broker.datamgr, broker.query_cache,
                                     broker_db, broker.pnp_path, broker.from_q,
                                     counters=broker.livestatus.counters)
        self.stop_requested = False
        self.buffer_list = []
        now = time.time()
        self.start_time = now
        self.last_read = self.last_write = now
        self.write_timeout = self.read_timeout = 90  # TODO: use parameters from somewhere..
        self.logger = logger
        self.last_query_time = None
        self.requests_received = 0  # number of requests received

    def __str__(self):
        return 'livestatus-th-%s nr=%s' % (self.ident, self.requests_received)

    def get_request(self):
        ''' Try to get the next request available in our input buffer.
        If there is one:
            -> returns it (with its ending \n\n) and clear the input buffer of it.
        If none is yet fully available:
            -> returns None.
        '''
        buf = b''
        for idx, data in enumerate(self.buffer_list):
            buf += data
            endline = buf.find(b'\n\n')
            sz = 2
            if endline < 0:
                endline = buf.find(b'\r\n\r\n')
                sz = 4
            if endline >= 0:
                for di in range(idx):
                    del self.buffer_list[0]
                self.buffer_list[0] = self.buffer_list[0][endline + sz:]
                if not self.buffer_list[0]:
                    del self.buffer_list[0]
                self.requests_received += 1
                return buf[:endline + sz]
        return None

    def _read(self, size=RECV_SIZE):
        '''Read at most `size´ bytes of data.
        :return: the data read.
        '''
        try:
            data = self.client_sock.recv(size)
        except socket.error as err:
            if err.args[0] == errno.EWOULDBLOCK:
                # but should not happen as we are in non-blocking mode..
                return b''
            else:
                raise Error.ClientReadError('Could not read from client: %s' % err)
        if not data:
            raise Error.client_left
        self.last_read = time.time()
        return data

    def read_request(self):
        '''
        :return: a full bytes buffer which should contain a valid LiveStatus request
        '''

        fds = [self.client_sock]
        timeout_time = time.time() + self.read_timeout

        request = self.get_request()  # there can be already buffered request
        if request is not None:
            return request

        while not self.stop_requested:
            inputready, _, exceptready = select.select(fds, [], [], 1)
            if exceptready:
                raise Error.client_error
            if inputready:
                try:
                    data = self._read()
                except Error.ClientLeft:
                    # special case : if we already got some data,
                    # AND it ends by a '\n' :
                    if (self.buffer_list and self.buffer_list[-1]
                            and self.buffer_list[-1].endswith(b'\n')):
                        # then try to consider it as a valid query
                        self.logger.debug(
                            "Have a query not fully terminated but input closed by remote side.. "
                            "Let's consider this as a valid query and try process it..")
                        ret = b''.join(self.buffer_list)
                        del self.buffer_list[:]
                        return ret
                    # otherwise simply let the ClientLeft propagate:
                    raise

                self.buffer_list.append(data)
                request = self.get_request()
                if request is not None:
                    self.last_query_time = time.time()
                    return request
                continue
            if time.time() > timeout_time:
                raise Error.ClientTimeout('Timeout reading full request from client')
            timeout_time += self.read_timeout

        raise Error.Interrupted('We have been interrupted')

    def _send_data(self, data):
        if not data:
            return
        # socket.send() requires bytes in Python 3; responses are built as text.
        if isinstance(data, str):
            data = data.encode('utf-8', 'replace')
        fds = [self.client_sock]
        total_sent = 0
        len_data = len(data)
        timeout_time = time.time() + self.write_timeout

        while not self.stop_requested:
            _, outputready, exceptready = select.select([], fds, [], 1)
            if exceptready:
                raise Error.client_error
            if not outputready:
                if time.time() - self.last_write > self.write_timeout:
                    raise Error.ClientTimeout('write timeout')
                continue
            try:
                sent = self.client_sock.send(data[total_sent:])
            except socket.error as err:
                if err.args[0] == errno.EWOULDBLOCK:
                    # but should not happen as we are in non-blocking mode..
                    continue
                else:
                    raise Error.ClientWriteError('Could not send response: %s' % err)
            if sent <= 0:
                raise Error.client_left
            self.last_write = time.time()
            total_sent += sent
            if total_sent >= len_data:
                return
            timeout_time += self.write_timeout

        raise Error.interrupted

    def send_response(self, response):
        if not isinstance(response, LiveStatusListResponse):
            response = [response]
        for data in response:
            self._send_data(data)

    def request_stop(self):
        self.stop_requested = True

    def handle_wait_query(self, wait, query):
        while not self.stop_requested:
            if wait.condition_fulfilled():
                break
            elif wait.wait_timeout:
                now = time.time()
                if now - wait.wait_start > wait.wait_timeout:
                    break
            time.sleep(1)
        else:
            raise Error.Interrupted
        output, _ = query.process_query()
        return output


    def handle_request(self, request_data):
        # The request is read as raw bytes from the socket; the parsing and
        # query processing work on text, so decode it once here (Python 3).
        if isinstance(request_data, bytes):
            request_data = request_data.decode('utf-8', 'replace')
        # Security: COMMAND lines are administrative external commands
        # (downtimes, comments, check forcing...). Refuse them unless this
        # client is explicitly allowed to send them, BEFORE any parsing or
        # execution happens.
        contains_command = self._request_contains_command(request_data)
        may_send_commands = self._client_may_send_commands() \
            if contains_command else False
        # Resolve the default submitter identity for COMMAND lines: when the
        # client is trusted (allow_commands=1 AND allowed_hosts match or
        # local unix socket -- enforced below) and sent no AuthUser header
        # (frontends like Thruk never do), attribute the command to the
        # configured default_command_author contact instead of 'anonymous'
        # so the daemon-side enforce_command_authorization check consults
        # that contact's can_submit_commands rights. An explicit AuthUser
        # always keeps priority (resolved in the command query). Empty
        # option -> unchanged behavior ('anonymous').
        default_command_author = ''
        if may_send_commands:
            default_command_author = getattr(
                self.livestatus_broker, 'default_command_author', '') or ''
        # Audit F3 option C: log every RECEIVED command (whether it will
        # be accepted or refused by the gates below) with the declared
        # author, the client address and the full command line -- the
        # audit trail must exist even for refused commands. The outcome
        # (executed / REFUSED) is logged daemon-side.
        if contains_command:
            self._audit_log_commands(request_data, default_command_author)
        # Audit F3 option A: when require_command_secret is enabled
        # (OPT-IN, default 0 for Thruk compatibility), every COMMAND
        # request must carry the inter-daemon shared secret in an
        # 'X-Shinken-Token:' line. The secret is VERIFIED here (constant
        # time comparison) -- unlike the self-declared AuthUser, it is a
        # real authentication of the command submitter. Missing or wrong
        # token -> refused (403) with a WARNING carrying the client
        # address. Fail-closed: if the broker loaded no secret, every
        # COMMAND is refused.
        if contains_command and getattr(
                self.livestatus_broker, 'require_command_secret', False):
            import hmac
            from shinken.misc.sharedsecret import HEADER_NAME
            expected = getattr(self.livestatus_broker, 'command_secret', '') or ''
            presented = self._request_token(request_data) or ''
            if not expected or not presented \
                    or not hmac.compare_digest(expected, presented):
                if isinstance(self.client_address, tuple):
                    client = '%s:%s' % (self.client_address[0],
                                        self.client_address[1])
                else:
                    client = 'unix:%s' % (self.client_address,)
                logger.warning(
                    "[Livestatus] COMMAND refused from %s: missing or "
                    "invalid shared secret (%s line, require_command_secret "
                    "is enabled)", client, HEADER_NAME)
                self._send_error_response(
                    403, 'command shared secret required '
                         '(%s line, require_command_secret is enabled)'
                         % HEADER_NAME, request_data)
                return
        if contains_command and not may_send_commands:
            self._send_error_response(
                403, 'external commands are not allowed for this client',
                request_data)
            return
        # Security (audit finding "mod-livestatus/authuser-unverified"): when
        # require_authuser is enabled (OPT-IN, default 0 for Thruk
        # compatibility -- Thruk never sends an AuthUser header), refuse
        # queries carrying no AuthUser header BEFORE any parsing -- an
        # anonymous query would otherwise get the full data view. AuthUser
        # stays self-declared (not an authentication); see module.py
        # require_authuser comment. The getattr fallback matches the
        # module.py default (False).
        if getattr(self.livestatus_broker, 'require_authuser', False) \
                and not self._request_has_authuser(request_data):
            self._send_error_response(
                403, 'AuthUser header required (require_authuser is enabled)',
                request_data)
            return
        response, _ = self.livestatus.handle_request(
            request_data, default_command_author=default_command_author)

        try:
            if not isinstance(response, (LiveStatusListResponse, str, bytes)):
                # must be a wait query..
                response = self.handle_wait_query(*response)
            if response:
                self.send_response(response)
        except LiveStatusQueryError as err:
            code, detail = err.args
            self._send_error_response(code, detail, request_data)

    def _audit_log_commands(self, request_data, default_command_author):
        """Audit log (F3 option C) of every RECEIVED COMMAND line:
        declared author, client address and full command line.

        Called for accepted AND refused commands (the audit trail must
        exist for both); the execution outcome is logged daemon-side.
        The author resolution mirrors livestatus_command_query.py:
        explicit AuthUser > default_command_author > 'anonymous'. AuthUser
        is self-declared (not an authentication) -- this log is the audit
        trail, the access boundary is allowed_hosts / the unix socket.
        """
        declared_authuser = None
        commands = []
        for line in request_data.splitlines():
            line = line.strip()
            if not line:
                continue
            # Tools like NagVis send KEYWORD:option, and we prefer to have
            # a space following the:
            if ':' in line and ' ' not in line:
                line = line.replace(':', ': ')
            keyword = line.split(' ')[0].rstrip(':')
            if keyword == 'AuthUser':
                declared_authuser = line.split(' ', 1)[1] if ' ' in line else ''
            elif keyword == 'COMMAND':
                commands.append(line.split(' ', 1)[1] if ' ' in line else line)
        author = declared_authuser or default_command_author or 'anonymous'
        if isinstance(self.client_address, tuple):
            client = '%s:%s' % (self.client_address[0], self.client_address[1])
        else:
            client = 'unix:%s' % (self.client_address,)
        for command in commands:
            # Module-level logger: same object as self.logger in
            # production, but robust for clients built without __init__.
            logger.info(
                "[Livestatus Audit] COMMAND from %s author=%s: %s",
                client, author, command)

    @staticmethod
    def _request_has_authuser(request_data):
        """True if the request carries an AuthUser header line.

        Mirrors the keyword parsing of livestatus_request.py.
        """
        for line in request_data.splitlines():
            line = line.strip()
            if not line:
                continue
            # Tools like NagVis send KEYWORD:option, and we prefer to have
            # a space following the:
            if ':' in line and ' ' not in line:
                line = line.replace(':', ': ')
            keyword = line.split(' ')[0].rstrip(':')
            if keyword == 'AuthUser':
                return True
        return False

    @staticmethod
    def _request_token(request_data):
        """Extract the shared secret presented in an 'X-Shinken-Token:'
        line (audit F3 option A), or None when absent.

        Mirrors the keyword parsing of livestatus_request.py.
        """
        from shinken.misc.sharedsecret import HEADER_NAME
        for line in request_data.splitlines():
            line = line.strip()
            if not line:
                continue
            # Tools like NagVis send KEYWORD:option, and we prefer to have
            # a space following the:
            if ':' in line and ' ' not in line:
                line = line.replace(':', ': ')
            keyword = line.split(' ')[0].rstrip(':')
            if keyword == HEADER_NAME:
                return line.split(' ', 1)[1].strip() if ' ' in line else ''
        return None

    @staticmethod
    def _request_contains_command(request_data):
        """True if the request holds at least one COMMAND line.

        Mirrors the keyword parsing of livestatus_request.py.
        """
        for line in request_data.splitlines():
            line = line.strip()
            if not line:
                continue
            # Tools like NagVis send KEYWORD:option, and we prefer to have
            # a space following the:
            if ':' in line and ' ' not in line:
                line = line.replace(':', ': ')
            keyword = line.split(' ')[0].rstrip(':')
            if keyword == 'COMMAND':
                return True
        return False

    def _client_may_send_commands(self):
        """True if this client is allowed to submit external commands.

        Commands are disabled unless the module configuration explicitly
        enables them (allow_commands). TCP clients must then match an
        allowed_hosts entry; clients on the local unix socket are trusted
        through the socket file permissions (0660).
        """
        broker = self.livestatus_broker
        if not getattr(broker, 'allow_commands', False):
            return False
        if not isinstance(self.client_address, tuple):
            # Unix socket client: local, restricted by file permissions.
            return True
        client_ip = self.client_address[0]
        return client_ip in getattr(broker, 'allowed_hosts', [])

    def _send_error_response(self, code, detail, request_data):
        response = LiveStatusResponse()
        response.set_error(code, detail)
        if 'fixed16' in request_data:
            response.responseheader = 'fixed16'
        output, _ = response.respond()
        self.send_response(output)

    def run(self):
        assert isinstance(self.livestatus, LiveStatus)
        self.livestatus.db.open()
        try:
            while not self.stop_requested:
                # note: self.stop_requested is(SHOULD BE) checked in all our inner loops
                request_bytes = self.read_request()
                self.handle_request(request_bytes)
        except Error.Interrupted:
            pass
        except Error.ClientLeft as err:
            if self.buffer_list:
                self.logger.error('Client left while some data remaining in input buffer: %s', err)
        except LiveStatusClientError as err:
            self.logger.error('LiveStatusClientError: %s', err)
        except Exception as err:
            self.logger.error('Unexpected error: %s ; traceback: %s', err, traceback.format_exc())
        finally:
            try:
                self.client_sock.shutdown(socket.SHUT_RDWR)
            except Exception as err:
                self.logger.warning('Error on client socket shutdown: %s', err)
            try:
                self.client_sock.close()
            except Exception as err:
                self.logger.warning('Error on client socket close: %s', err)
            try:
                self.livestatus.db.close()
            except Exception as err:
                self.logger.warning('Error on close database: %s', err)

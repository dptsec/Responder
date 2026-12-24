#!/usr/bin/env python3
# This file is part of Responder, a network take-over set of tools
# created and maintained by Laurent Gaffie.
# email: laurent.gaffie@gmail.com
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
import sys
import os
import random
import _thread

BASEDIR = os.path.realpath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, BASEDIR)

import settings
if not hasattr(settings, 'Config'):
    settings.init()
    settings.Config.PY2OR3 = "PY3" if sys.version_info > (3, 0) else "PY2"
    settings.Config.ExternalIP = None
    settings.Config.NOESS_On_Off = False
    settings.Config.AnalyzeMode = False
    settings.Config.MachineName = 'WIN-' + ''.join([random.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') for _ in range(11)])
    settings.Config.Domain = ''.join([random.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') for _ in range(4)])
    settings.Config.DomainName = settings.Config.Domain + '.LOCAL'
    settings.Config.MachineNego = ''.join([random.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') for _ in range(9)]) + '$@' + settings.Config.DomainName
    settings.Config.RPCPort = random.randrange(45000, 49999)

from servers.Browser import WorkstationFingerPrint, RequestType, RAPThisDomain, RapFinger
from socketserver import UDPServer, ThreadingMixIn, BaseRequestHandler
from threading import Lock
from utils import *

_lock = Lock()

def ParseRoles(data):
    if len(data) != 4:
        return ''
    if isinstance(data, str):
        data = data.encode('latin-1')

    AllRoles = {
            'Workstation':           (data[0] >> 0) & 1,
            'Server':                (data[0] >> 1) & 1,
            'SQL':                   (data[0] >> 2) & 1,
            'Domain Controller':     (data[0] >> 3) & 1,
            'Backup Controller':     (data[0] >> 4) & 1,
            'Time Source':           (data[0] >> 5) & 1,
            'Apple':                 (data[0] >> 6) & 1,
            'Novell':                (data[0] >> 7) & 1,
            'Member':                (data[1] >> 0) & 1,
            'Print':                 (data[1] >> 1) & 1,
            'Dialin':                (data[1] >> 2) & 1,
            'Xenix':                 (data[1] >> 3) & 1,
            'NT Workstation':        (data[1] >> 4) & 1,
            'WfW':                   (data[1] >> 5) & 1,
            'Unused':                (data[1] >> 6) & 1,
            'NT Server':             (data[1] >> 7) & 1,
            'Potential Browser':     (data[2] >> 0) & 1,
            'Backup Browser':        (data[2] >> 1) & 1,
            'Master Browser':        (data[2] >> 2) & 1,
            'Domain Master Browser': (data[2] >> 3) & 1,
            'OSF':                   (data[2] >> 4) & 1,
            'VMS':                   (data[2] >> 5) & 1,
            'Windows 95+':           (data[2] >> 6) & 1,
            'DFS':                   (data[2] >> 7) & 1,
            'Local':                 (data[3] >> 6) & 1,
            'Domain Enum':           (data[3] >> 7) & 1,
    }

    return ', '.join(k for k,v in list(AllRoles.items()) if v == 1)


class BrowserListener(BaseRequestHandler):
    def handle(self):
        try:
            data, socket = self.request

            with _lock:
                DataOffset    = struct.unpack('<H',data[139:141])[0]
                BrowserPacket = data[82+DataOffset:]
                ReqType       = RequestType(BrowserPacket[0:1])

                Domain = Decode_Name(NetworkRecvBufferPython2or3(data[49:81]))
                Name   = Decode_Name(NetworkRecvBufferPython2or3(data[15:47]))
                Role1  = NBT_NS_Role(NetworkRecvBufferPython2or3(data[45:48]))
                Role2  = NBT_NS_Role(NetworkRecvBufferPython2or3(data[79:82]))
                Fprint = WorkstationFingerPrint(data[190:192])
                Roles  = ParseRoles(data[192:196])

                print(text("[BROWSER] Request Type : %s" % ReqType))
                print(text("[BROWSER] Address      : %s" % self.client_address[0]))
                print(text("[BROWSER] Domain       : %s" % Domain))
                print(text("[BROWSER] Name         : %s" % Name))
                print(text("[BROWSER] Main Role    : %s" % Role1))
                print(text("[BROWSER] 2nd Role     : %s" % Role2))
                print(text("[BROWSER] Fingerprint  : %s" % Fprint))
                print(text("[BROWSER] Role List    : %s" % Roles))

                RAPThisDomain(self.client_address[0], Domain)
        except Exception:
            pass


class ThreadingUDPServer(ThreadingMixIn, UDPServer):
    def server_bind(self):
        self.allow_reuse_address = 1
        UDPServer.server_bind(self)

def serve_thread_udp_broadcast(host, port, handler):
    try:
        server = ThreadingUDPServer(('', port), handler)
        server.serve_forever()
    except:
        print("Error starting UDP server on port " + str(port) + ", check permissions or other servers running.")

if __name__ == "__main__":
    try:
        print("Listening for BROWSER datagrams...")
        _thread.start_new(serve_thread_udp_broadcast,('', 138,  BrowserListener))

        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        sys.exit("\r Exiting...")

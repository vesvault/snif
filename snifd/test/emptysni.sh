#!/bin/bash
#
# A ClientHello whose server_name carries an empty host name (snifd/cln.c):
# OpenSSL passes it to the relay's SNI callback as "", for which there is
# no host. The relay must turn that client away with an alert and keep
# relaying; it used to read through a NULL host and die (SIGSEGV), dropping
# every connection it carried. A hello with no server_name at all is
# turned away the same way. One relay; a connector for dev.test with a
# certificate from a throwaway CA; an openssl s_server behind the
# connector; the client is python3's ssl over a plain socket, with its
# hello rewritten before it is sent.
#
#   snifd/test/emptysni.sh [path/to/snifd]
#
# Uses ports 23130, 23133, 23453 and 23454 on 127.0.0.1. Needs openssl and
# python3. Exits non-zero if any check fails.

SNIFD=$(realpath "${1:-$(dirname "$0")/../snifd}")
PASS=0; FAIL=0
check() {	# check [1] <what>: a failed condition expands to nothing, leaving one argument
    if [ $# = 2 ] && [ "$1" = 1 ]; then echo "ok - $2"; PASS=$((PASS + 1)); else echo "NOT OK - ${@: -1}"; FAIL=$((FAIL + 1)); fi
}

T=$(mktemp -d /var/tmp/snif-emptysni.XXXXXX)
cleanup() { kill $(jobs -p) 2>/dev/null; sleep 0.3; rm -rf "$T"; }
trap cleanup EXIT
cd "$T" || exit 1

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=test-ca -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=dev.test \
    -keyout dev.key -out dev.csr 2>/dev/null
openssl x509 -req -in dev.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 -out dev.crt 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=backend -keyout be.key -out be.pem 2>/dev/null

# cl.py <port> <mode>: a client for dev.test. whole: the hello as python
# makes it, then the rest of the handshake, trusting only the backend's
# certificate. empty: the hello with its host name cut to zero bytes. none:
# the hello without a server_name extension. Prints "<result> <ms>": ok,
# alert:<description number>, eof, reset or timeout.
cat >cl.py <<'EOF'
import socket, ssl, sys, time
port, mode = int(sys.argv[1]), sys.argv[2]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_verify_locations('be.pem')
ctx.check_hostname = False
inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
tls = ctx.wrap_bio(inc, out, server_hostname='dev.test')
try:
    tls.do_handshake()
except ssl.SSLWantReadError:
    pass
h = out.read()

def rewrite(h, sni):
    # one record holding the ClientHello: replace the server_name
    # extension (type 0) with <sni>, then fix the three lengths around it
    assert h[0] == 0x16 and h[5] == 0x01 and len(h) == 5 + int.from_bytes(h[3:5], 'big')
    b = h[9:]
    p = 2 + 32
    p += 1 + b[p]
    p += 2 + int.from_bytes(b[p:p + 2], 'big')
    p += 1 + b[p]
    xl = p
    p += 2
    while p < len(b):
        t, l = int.from_bytes(b[p:p + 2], 'big'), int.from_bytes(b[p + 2:p + 4], 'big')
        if t == 0:
            b = b[:p] + sni + b[p + 4 + l:]
            break
        p += 4 + l
    else:
        sys.exit('no server_name in the hello')
    b = b[:xl] + (len(b) - xl - 2).to_bytes(2, 'big') + b[xl + 2:]
    hs = b'\x01' + len(b).to_bytes(3, 'big') + b
    return h[:3] + len(hs).to_bytes(2, 'big') + hs

if mode == 'empty':
    # extension 0, 5 bytes: a 3-byte list holding one host_name of length 0
    h = rewrite(h, bytes.fromhex('0000' '0005' '0003' '00' '0000'))
elif mode == 'none':
    h = rewrite(h, b'')

try:
    s = socket.create_connection(('127.0.0.1', port), timeout=5)
except OSError:
    print('refused', 0)	# no relay listening any more
    sys.exit()
t = time.time()
ms = lambda: int((time.time() - t) * 1000)
if mode != 'whole':
    # read what the relay answers until it hangs up
    try:
        s.sendall(h)
        r = b''
        while True:
            d = s.recv(4096)
            if not d:
                break
            r += d
        if len(r) >= 7 and r[0] == 0x15:
            print('alert:%d' % r[6], ms())
        else:
            print('eof', ms())
    except socket.timeout:
        print('timeout', ms())
    except OSError:
        print('reset', ms())
    sys.exit()
try:
    s.sendall(h)
    while True:
        try:
            tls.do_handshake()
            break
        except ssl.SSLWantReadError:
            d = out.read()
            if d:
                s.sendall(d)
            d = s.recv(16384)
            if not d:
                print('eof', ms())
                sys.exit()
            inc.write(d)
    s.sendall(out.read())
    print('ok', ms())
except ssl.SSLError as e:
    print('alert:' + str(e.reason), ms())
except socket.timeout:
    print('timeout', ms())
except OSError:
    print('reset', ms())
EOF

openssl s_server -quiet -accept 127.0.0.1:23454 -cert be.pem -key be.key -www >/dev/null 2>&1 &
SSL_CERT_FILE=$T/ca.pem "$SNIFD" -l 127.0.0.1:23133 -s 127.0.0.1:23130 127.0.0.1:23453 >relay.log 2>&1 &
RELAY=$!
sleep 1
SSL_CERT_FILE=$T/ca.pem "$SNIFD" -c dev.crt -k dev.key -r 127.0.0.1:23133 23453:127.0.0.1:23454 >conn.log 2>&1 &
sleep 1.5

client() { python3 cl.py 23453 "$1"; }
alive() { kill -0 $RELAY 2>/dev/null; }

set -- $(client whole)
check $([ "$1" = ok ] && echo 1) "a hello for dev.test reaches the device [$*]"

set -- $(client empty)
check $([ "$1" = alert:112 ] && echo 1) "a hello with an empty host name gets an unrecognized_name alert [$*]"
sleep 0.5
check $(alive && echo 1) "the relay is still running after the empty host name"

set -- $(client none)
check $([ "$1" = alert:112 ] && echo 1) "a hello with no server_name gets an unrecognized_name alert [$*]"
sleep 0.5
check $(alive && echo 1) "the relay is still running after the hello with no server_name"

set -- $(client whole)
check $([ "$1" = ok ] && echo 1) "a hello for dev.test still reaches the device afterwards [$*]"

alive || { wait $RELAY; echo "# relay exit status $?"; }
echo "$PASS passed, $FAIL failed"
[ $FAIL = 0 ]

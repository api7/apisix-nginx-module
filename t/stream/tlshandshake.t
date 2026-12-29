use t::APISIX_NGINX 'no_plan';

run_tests();

__DATA__

=== TEST 1: a failed handshake returns the error
--- skip_nginx
2: < 1.31.10
--- stream_config
    lua_ssl_trusted_certificate ../../certs/mtls_ca.crt;

    server {
        listen unix:$TEST_NGINX_HTML_DIR/tls.sock ssl;
        ssl_certificate ../../certs/mtls_server.crt;
        ssl_certificate_key ../../certs/mtls_server.key;
        return "ok";
    }

    server {
        listen unix:$TEST_NGINX_HTML_DIR/untrusted.sock ssl;
        ssl_certificate ../../certs/test2.crt;
        ssl_certificate_key ../../certs/test2.key;
        return "ok";
    }

    server {
        listen unix:$TEST_NGINX_HTML_DIR/plain.sock;
        return "not a TLS record";
    }
--- stream_server_config
    content_by_lua_block {
        local function handshake(name, reused_session, server_name)
            local sock = ngx.socket.tcp()
            sock:settimeout(2000)
            assert(sock:connect("unix:$TEST_NGINX_HTML_DIR/" .. name .. ".sock"))
            local ok, err = sock:sslhandshake(reused_session, server_name, true)
            ngx.say(name, ": ", ok and "ok" or ok, ", ", err)
            sock:close()
        end

        for _, reused_session in ipairs({false, true}) do
            handshake("tls", reused_session, "admin.apisix.dev")
            handshake("tls", reused_session, "other.apisix.dev")
            handshake("untrusted", reused_session, "admin.apisix.dev")
            handshake("plain", reused_session, "admin.apisix.dev")
        end
    }
--- stream_request
--- stream_response
tls: ok, nil
tls: nil, certificate host mismatch
untrusted: nil, 18: self-signed certificate
plain: nil, handshake failed
tls: ok, nil
tls: nil, certificate host mismatch
untrusted: nil, 18: self-signed certificate
plain: nil, handshake failed
--- error_log
stream lua tls certificate verify error: (18: self-signed certificate)
stream lua tls certificate does not match host "other.apisix.dev"
--- no_error_log
[alert]



=== TEST 2: a handshake that completes at once still fails on a bad certificate
The client socket is blocking, so the handshake with the external server ends
in a single call.
--- skip_nginx
2: < 1.31.10
--- stream_config
    lua_ssl_trusted_certificate ../../certs/mtls_ca.crt;
--- stream_server_config
    content_by_lua_block {
        local ffi = require "ffi"
        local bit = require "bit"
        require "resty.core.socket"
        ffi.cdef[[
        int fcntl(int fd, int cmd, ...);
        ]]
        local F_GETFL, F_SETFL, O_NONBLOCK = 3, 4, 2048

        local function handshake(cert, reused_session)
            local dir = "$TEST_NGINX_CERT_DIR/"
            local pipe = assert(io.popen(
                "echo $$; exec openssl s_server -www -accept 127.0.0.1:0"
                .. " -cert " .. dir .. cert .. ".crt"
                .. " -key " .. dir .. cert .. ".key"
                .. " </dev/null 2>&1"))
            local pid = pipe:read("*l")
            local port
            repeat
                local line = assert(pipe:read("*l"), "s_server did not start")
                port = line:match("^ACCEPT .+:(%d+)$")
            until port

            local sock = ngx.socket.tcp()
            sock:settimeout(2000)
            assert(sock:connect("127.0.0.1", tonumber(port)))

            local fd = sock:getfd()
            local flags = ffi.C.fcntl(fd, F_GETFL)
            flags = bit.band(flags, bit.bnot(O_NONBLOCK))
            assert(ffi.C.fcntl(fd, F_SETFL, ffi.new("int", flags)) == 0)

            local ok, err = sock:sslhandshake(reused_session, "admin.apisix.dev", true)
            ngx.say(cert, ": ", ok and "ok" or ok, ", ", err)

            sock:close()
            os.execute("kill " .. pid)
            pipe:close()
        end

        for _, reused_session in ipairs({false, true}) do
            handshake("mtls_server", reused_session)
            handshake("test2", reused_session)
        end
    }
--- stream_request
--- stream_response
mtls_server: ok, nil
test2: nil, self-signed certificate
mtls_server: ok, nil
test2: nil, self-signed certificate
--- error_log
ngx_ssl_handshake returned: 0
--- no_error_log
ngx_ssl_handshake returned: -2

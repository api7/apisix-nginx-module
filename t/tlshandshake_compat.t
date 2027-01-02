use t::APISIX_NGINX 'no_plan';

no_root_location();
run_tests();

__DATA__

=== TEST 1: sslhandshake works on both ngx.socket.tcp() and ngx.socket.stream() objects (http)
--- config
    listen unix:$TEST_NGINX_HTML_DIR/nginx.sock ssl;
    ssl_certificate ../../certs/test.crt;
    ssl_certificate_key ../../certs/test.key;

    location = /up {
        return 200 'ok';
    }

    location = /t {
        content_by_lua_block {
            for _, ctor in ipairs({"tcp", "stream"}) do
                local sock = ngx.socket[ctor]()
                sock:settimeout(2000)
                assert(sock:connect("unix:$TEST_NGINX_HTML_DIR/nginx.sock"))

                local pok, sess, err = pcall(sock.sslhandshake, sock,
                                             nil, nil, false)
                ngx.say(ctor, " pcall: ", pok, ", session: ",
                        sess ~= nil, ", err: ", err)
                sock:close()
            end
        }
    }
--- response_body
tcp pcall: true, session: true, err: nil
stream pcall: true, session: true, err: nil



=== TEST 2: tlshandshake works on both ngx.socket.tcp() and ngx.socket.stream() objects (http)
--- config
    listen unix:$TEST_NGINX_HTML_DIR/nginx.sock ssl;
    ssl_certificate ../../certs/test.crt;
    ssl_certificate_key ../../certs/test.key;

    location = /up {
        return 200 'ok';
    }

    location = /t {
        content_by_lua_block {
            for _, ctor in ipairs({"tcp", "stream"}) do
                local sock = ngx.socket[ctor]()
                sock:settimeout(2000)
                assert(sock:connect("unix:$TEST_NGINX_HTML_DIR/nginx.sock"))

                local pok, sess, err = pcall(sock.tlshandshake, sock)
                ngx.say(ctor, " pcall: ", pok, ", session: ",
                        sess ~= nil, ", err: ", err)
                sock:close()
            end
        }
    }
--- response_body
tcp pcall: true, session: true, err: nil
stream pcall: true, session: true, err: nil



=== TEST 3: sslhandshake/tlshandshake work on both constructors (stream subsystem)
--- stream_config
    server {
        listen unix:$TEST_NGINX_HTML_DIR/stream_tls.sock ssl;
        ssl_certificate ../../certs/test.crt;
        ssl_certificate_key ../../certs/test.key;
        content_by_lua_block {
            local sk = assert(ngx.req.socket(true))
            sk:send("hello")
        }
    }
--- stream_server_config
    content_by_lua_block {
        for _, ctor in ipairs({"tcp", "stream"}) do
            local sock = ngx.socket[ctor]()
            sock:settimeout(2000)
            assert(sock:connect("unix:$TEST_NGINX_HTML_DIR/stream_tls.sock"))

            local pok, sess, err = pcall(sock.sslhandshake, sock,
                                         nil, nil, false)
            ngx.say(ctor, " ssl pcall: ", pok, ", session: ",
                    sess ~= nil, ", err: ", err)
            sock:close()

            sock = ngx.socket[ctor]()
            sock:settimeout(2000)
            assert(sock:connect("unix:$TEST_NGINX_HTML_DIR/stream_tls.sock"))

            pok, sess, err = pcall(sock.tlshandshake, sock)
            ngx.say(ctor, " tls pcall: ", pok, ", session: ",
                    sess ~= nil, ", err: ", err)
            sock:close()
        end
    }
--- stream_request
--- stream_response
tcp ssl pcall: true, session: true, err: nil
tcp tls pcall: true, session: true, err: nil
stream ssl pcall: true, session: true, err: nil
stream tls pcall: true, session: true, err: nil



=== TEST 4: file-based TLS options can be reused across connections
--- config
    listen unix:$TEST_NGINX_HTML_DIR/nginx.sock ssl;
    ssl_certificate ../../certs/mtls_server.crt;
    ssl_certificate_key ../../certs/mtls_server.key;
    ssl_client_certificate ../../certs/mtls_ca.crt;
    ssl_verify_client on;

    location = /up {
        return 200 "ok\n";
    }

    location = /t {
        content_by_lua_block {
            local options = {
                client_cert_path = "t/certs/mtls_client.crt",
                client_priv_key_path = "t/certs/mtls_client.key",
            }

            for i = 1, 2 do
                local sock = ngx.socket.tcp()
                sock:settimeout(2000)
                assert(sock:connect("unix:$TEST_NGINX_HTML_DIR/nginx.sock"))

                local pok, sess, err = pcall(sock.tlshandshake, sock, options)
                ngx.say(i, " pcall: ", pok, ", session: ",
                        sess ~= nil, ", err: ", err)

                if pok and sess then
                    assert(sock:send("GET /up HTTP/1.0\r\nHost: localhost\r\n\r\n"))
                    assert(sock:receive("*a"))
                end
                sock:close()
            end

            ngx.say("options untouched: ",
                    options.client_cert == nil and
                    options.client_priv_key == nil)
        }
    }
--- response_body
1 pcall: true, session: true, err: nil
2 pcall: true, session: true, err: nil
options untouched: true



=== TEST 5: sslhandshake and tlshandshake present the certificate set with setclientcert
--- config
    listen unix:$TEST_NGINX_HTML_DIR/nginx.sock ssl;
    ssl_certificate ../../certs/mtls_server.crt;
    ssl_certificate_key ../../certs/mtls_server.key;
    ssl_client_certificate ../../certs/mtls_ca.crt;
    ssl_verify_client optional;

    location = /up {
        return 200 "$ssl_client_verify\n";
    }

    location = /t {
        content_by_lua_block {
            local ssl = require("ngx.ssl")

            local function read_file(path)
                local f = assert(io.open(path))
                local content = assert(f:read("*a"))
                assert(f:close())
                return content
            end

            local cert = assert(ssl.parse_pem_cert(read_file("t/certs/mtls_client.crt")))
            local pkey = assert(ssl.parse_pem_priv_key(read_file("t/certs/mtls_client.key")))

            local handshakes = {
                sslhandshake = function (sock)
                    return sock:sslhandshake(false, nil, false)
                end,
                tlshandshake = function (sock)
                    return sock:tlshandshake({reused_session = false})
                end,
            }

            for _, name in ipairs({"sslhandshake", "tlshandshake"}) do
                for _, set_cert in ipairs({true, false}) do
                    local sock = ngx.socket.tcp()
                    sock:settimeout(2000)
                    assert(sock:connect("unix:$TEST_NGINX_HTML_DIR/nginx.sock"))
                    if set_cert then
                        assert(sock:setclientcert(cert, pkey))
                    end

                    assert(handshakes[name](sock))
                    assert(sock:send("GET /up HTTP/1.0\r\nHost: localhost\r\n\r\n"))
                    local res = assert(sock:receive("*a"))
                    ngx.say(name, ", setclientcert: ", set_cert,
                            ", client verify: ", res:match("\r\n\r\n(%S+)"))
                    sock:close()
                end
            end
        }
    }
--- response_body
sslhandshake, setclientcert: true, client verify: SUCCESS
sslhandshake, setclientcert: false, client verify: NONE
tlshandshake, setclientcert: true, client verify: SUCCESS
tlshandshake, setclientcert: false, client verify: NONE



=== TEST 6: a client certificate in the tlshandshake options takes precedence over setclientcert
--- config
    listen unix:$TEST_NGINX_HTML_DIR/nginx.sock ssl;
    ssl_certificate ../../certs/mtls_server.crt;
    ssl_certificate_key ../../certs/mtls_server.key;
    ssl_client_certificate ../../certs/mtls_ca.crt;
    ssl_verify_client optional;

    location = /up {
        return 200 "$ssl_client_verify\n";
    }

    location = /t {
        content_by_lua_block {
            local ssl = require("ngx.ssl")

            local function read_file(path)
                local f = assert(io.open(path))
                local content = assert(f:read("*a"))
                assert(f:close())
                return content
            end

            -- test.crt is not signed by mtls_ca.crt
            local cert = assert(ssl.parse_pem_cert(read_file("t/certs/test.crt")))
            local pkey = assert(ssl.parse_pem_priv_key(read_file("t/certs/test.key")))

            local sock = ngx.socket.tcp()
            sock:settimeout(2000)
            assert(sock:connect("unix:$TEST_NGINX_HTML_DIR/nginx.sock"))
            assert(sock:setclientcert(cert, pkey))
            assert(sock:tlshandshake({
                reused_session = false,
                client_cert_path = "t/certs/mtls_client.crt",
                client_priv_key_path = "t/certs/mtls_client.key",
            }))
            assert(sock:send("GET /up HTTP/1.0\r\nHost: localhost\r\n\r\n"))
            local res = assert(sock:receive("*a"))
            ngx.say("client verify: ", res:match("\r\n\r\n(%S+)"))
            sock:close()
        }
    }
--- response_body
client verify: SUCCESS

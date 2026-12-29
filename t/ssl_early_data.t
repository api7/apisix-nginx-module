our ($SkipReason, $NoDebug);

BEGIN {
    my $nginx_binary = $ENV{'TEST_NGINX_BINARY'} || 'nginx';
    my $version = eval { `$nginx_binary -V 2>&1` } // '';
    $NoDebug = $version !~ /--with-debug/;

    # the CVE-2026-132779 fix is only backported to this bundle
    if ($version !~ m{openresty/1\.31\.(?:9|11)\.}) {
        $SkipReason = "the write filter fix needs nginx 1.31.9 or 1.31.11 from the 1.31.8.1 or 1.31.9.1 patches";
    }
}

use t::APISIX_NGINX $SkipReason
    ? (skip_all => $SkipReason)
    : ('no_plan');

repeat_each(1);

run_tests;

__DATA__

=== TEST 1: no busy loop while an early data client withholds its Finished (CVE-2026-132779)
--- http_config
    server {
        listen 127.0.0.1:$TEST_NGINX_SERVER_SSL_PORT ssl;
        server_name test.com;
        ssl_certificate $TEST_NGINX_CERT_DIR/test.crt;
        ssl_certificate_key $TEST_NGINX_CERT_DIR/test.key;
        ssl_protocols TLSv1.3;
        ssl_early_data on;

        location = /big {
            content_by_lua_block {
                ngx.print(string.rep("a", 65536))
            }
        }
    }
--- config
    location = /t {
        content_by_lua_block {
            local ngx_pipe = require "ngx.pipe"
            local proc = assert(ngx_pipe.spawn({
                "python3", "$TEST_NGINX_CERT_DIR/../assets/early_data_stall.py",
                "$TEST_NGINX_SERVER_SSL_PORT", tostring(ngx.worker.pid()),
            }, {merge_stderr = true}))
            proc:set_timeouts(nil, 10000)
            local out = assert(proc:stdout_read_all())
            ngx.print(out)
            assert(proc:wait())
        }
    }
--- response_body
early data accepted
idle
HTTP/1.1 200 OK
--- error_log eval
# proves the server reached the stall: only a build --with-debug logs it
$::NoDebug ? [] : ["SSL_write: want read"]
--- no_error_log
[error]
[alert]
--- timeout: 15

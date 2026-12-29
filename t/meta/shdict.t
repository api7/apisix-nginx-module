use t::APISIX_NGINX 'no_plan';

add_block_preprocessor(sub {
    my ($block) = @_;

    if (!defined $block->config) {
        $block->set_value("config", "location /t { return 200; }");
    }
});

no_long_string();
run_tests();

__DATA__

=== TEST 1: http{} - sanity
--- http_config
    lua_shared_dict dict 1m;
--- config
    location = /t {
        content_by_lua_block {
            ngx.shared.dict:set("foo", 42)
            ngx.say(ngx.shared.dict:get("foo"))
        }
    }
--- response_body
42



=== TEST 2: stream{} - sanity
--- stream_config
    lua_shared_dict dict 1m;
--- stream_server_config
    content_by_lua_block {
        ngx.shared.dict:set("foo", 42)
        ngx.say(ngx.shared.dict:get("foo"))
    }
--- response_body
42



=== TEST 3: http{} and stream{} - shdicts are isolated
--- stream_config
    lua_shared_dict stream_dict 1m;
--- stream_server_config
    content_by_lua_block {
        ngx.shared.stream_dict:set("foo", 42)
        ngx.say("stream_dict: ", ngx.shared.stream_dict:get("foo"))
        ngx.say("http_dict: ", tostring(ngx.shared.http_dict))
    }
--- http_config
    lua_shared_dict http_dict 1m;

    log_by_lua_block {
        ngx.log(ngx.NOTICE, "in http stream_dict: ",
                tostring(ngx.shared.stream_dict))
    }
--- response_body
stream_dict: 42
http_dict: nil
--- error_log
in http stream_dict: nil



=== TEST 4: lua{} - shdict is shared by all subsystems
--- main_config
    lua {
        lua_shared_dict dict 1m;
    }
--- stream_server_config
    content_by_lua_block {
        ngx.say("from stream{}: ", ngx.shared.dict:get("key"))
        ngx.shared.dict:set("key", "set from stream{}")
    }
--- http_config
    access_by_lua_block {
        ngx.shared.dict:set("key", "set from http{}")
    }

    log_by_lua_block {
        ngx.log(ngx.NOTICE, "from http{}: ", ngx.shared.dict:get("key"))
    }
--- response_body
from stream{}: set from http{}
--- error_log
from http{}: set from stream{}



=== TEST 5: lua{} and http{} - same shdict name is invalid
--- main_config
    lua {
        lua_shared_dict dict 1m;
    }
--- http_config
    lua_shared_dict dict 1m;
--- ignore_response_body
--- must_die
--- error_log
[emerg]
the shared memory zone "dict" is already declared



=== TEST 6: lua{} and stream{} - same shdict name is invalid
--- main_config
    lua {
        lua_shared_dict dict 1m;
    }
--- stream_config
    lua_shared_dict dict 1m;
--- ignore_response_body
--- must_die
--- error_log
[emerg]
the shared memory zone "dict" is already declared



=== TEST 7: sanity check on ngx.shared size for each Lua VM
--- main_config
    lua {
        lua_shared_dict d1 1m;
        lua_shared_dict d2 1m;
    }
--- stream_config
    lua_shared_dict sd1 1m;
    lua_shared_dict sd2 1m;
--- stream_server_config
    content_by_lua_block {
        local n = 0
        for k in pairs(ngx.shared) do
            n = n + 1
        end
        ngx.say("stream ngx.shared nkeys: ", n)
    }
--- http_config
    lua_shared_dict hd1 1m;

    log_by_lua_block {
        local n = 0
        for k in pairs(ngx.shared) do
            n = n + 1
        end
        ngx.log(ngx.NOTICE, "http ngx.shared nkeys: ", n)
    }
--- response_body
stream ngx.shared nkeys: 4
--- error_log
http ngx.shared nkeys: 3



=== TEST 8: reject keys longer than 65535 bytes in store
--- http_config
    lua_shared_dict dict 1m;
--- config
    location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            require "resty.core.shdict"
            local C = ffi.C

            local zone = C.ngx_meta_lua_ffi_shdict_udata_to_zone(ngx.shared.dict[1])
            local key = string.rep("a", 65536)
            local errmsg = ffi.new("char *[1]")
            local forcible = ffi.new("int[1]")

            -- op 0 is set, value_type 3 is a number
            local rc = C.ngx_meta_lua_ffi_shdict_store(zone, 0, key, #key, 3,
                                                       nil, 0, 1, 0, 0,
                                                       errmsg, forcible)
            ngx.say("rc: ", rc)
            ngx.say("err: ", ffi.string(errmsg[0]))
        }
    }
--- response_body
rc: -1
err: key too long



=== TEST 9: reject keys longer than 65535 bytes in incr
--- http_config
    lua_shared_dict dict 1m;
--- config
    location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            require "resty.core.shdict"
            local C = ffi.C

            local zone = C.ngx_meta_lua_ffi_shdict_udata_to_zone(ngx.shared.dict[1])
            local key = string.rep("a", 65536)
            local value = ffi.new("double[1]", 1)
            local err = ffi.new("char *[1]")
            local forcible = ffi.new("int[1]")

            local rc = C.ngx_meta_lua_ffi_shdict_incr(zone, key, #key, value,
                                                      err, 1, 0, 0, forcible)
            ngx.say("rc: ", rc)
            ngx.say("err: ", ffi.string(err[0]))
        }
    }
--- response_body
rc: -1
err: key too long



=== TEST 10: accept a 65535-byte key in store
--- http_config
    lua_shared_dict dict 1m;
--- config
    location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            require "resty.core.shdict"
            local C = ffi.C

            local zone = C.ngx_meta_lua_ffi_shdict_udata_to_zone(ngx.shared.dict[1])
            local key = string.rep("a", 65535)
            local errmsg = ffi.new("char *[1]")
            local forcible = ffi.new("int[1]")

            -- op 0 is set, value_type 3 is a number
            local rc = C.ngx_meta_lua_ffi_shdict_store(zone, 0, key, #key, 3,
                                                       nil, 0, 1, 0, 0,
                                                       errmsg, forcible)
            ngx.say("rc: ", rc)
            ngx.say("value: ", ngx.shared.dict:get(key))
        }
    }
--- response_body
rc: 0
value: 1



=== TEST 11: accept a 65535-byte key in incr
--- http_config
    lua_shared_dict dict 1m;
--- config
    location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            require "resty.core.shdict"
            local C = ffi.C

            local zone = C.ngx_meta_lua_ffi_shdict_udata_to_zone(ngx.shared.dict[1])
            local key = string.rep("a", 65535)
            local value = ffi.new("double[1]", 1)
            local err = ffi.new("char *[1]")
            local forcible = ffi.new("int[1]")

            local rc = C.ngx_meta_lua_ffi_shdict_incr(zone, key, #key, value,
                                                      err, 1, 0, 0, forcible)
            ngx.say("rc: ", rc)
            ngx.say("value: ", ngx.shared.dict:get(key))
        }
    }
--- response_body
rc: 0
value: 1



=== TEST 12: compare_expire renews, clears and deletes only for the owner
--- skip_nginx
4: < 1.31.10
--- http_config
    lua_shared_dict dict 1m;
--- config
    location = /t {
        content_by_lua_block {
            local dict = ngx.shared.dict
            ngx.say("supported: ", require("resty.core.shdict").has_atomic_ownership)

            assert(dict:set("lock", "owner", 10))

            ngx.say("other: ", dict:compare_expire("lock", "OWNER", 100))
            ngx.say("prefix: ", dict:compare_expire("lock", "own", 100))
            ngx.say("ttl kept: ", dict:ttl("lock") <= 10)

            ngx.say("renew: ", dict:compare_expire("lock", "owner", 100))
            ngx.say("ttl renewed: ", dict:ttl("lock") > 10)

            ngx.say("clear: ", dict:compare_expire("lock", "owner", 0))
            ngx.say("ttl: ", dict:ttl("lock"))

            ngx.say("delete by other: ", dict:compare_expire("lock", "other"))
            ngx.say("value: ", dict:get("lock"))
            ngx.say("delete: ", dict:compare_expire("lock", "owner"))
            ngx.say("value: ", dict:get_stale("lock"))
            ngx.say("add: ", (dict:add("lock", "next")))
        }
    }
--- response_body
supported: true
other: nillock ownership lost
prefix: nillock ownership lost
ttl kept: true
renew: true
ttl renewed: true
clear: true
ttl: 0
delete by other: nillock ownership lost
value: owner
delete: true
value: nil
add: true



=== TEST 13: compare_expire declines missing, expired and non-string entries
--- skip_nginx
4: < 1.31.10
--- http_config
    lua_shared_dict dict 1m;
--- config
    location = /t {
        content_by_lua_block {
            local dict = ngx.shared.dict

            ngx.say("missing: ", dict:compare_expire("none", "owner", 10))

            assert(dict:set("lock", "owner", 0.01))
            ngx.sleep(0.05)
            ngx.say("expired: ", dict:compare_expire("lock", "owner", 10))
            ngx.say("value: ", dict:get("lock"))

            assert(dict:set("num", 1))
            ngx.say("number: ", dict:compare_expire("num", "1", 10))

            assert(dict:lpush("list", "owner"))
            ngx.say("list: ", dict:compare_expire("list", "owner"))
            ngx.say("llen: ", dict:llen("list"))

            assert(dict:set("empty", ""))
            ngx.say("empty: ", dict:compare_expire("empty", ""))
        }
    }
--- response_body
missing: nillock ownership lost
expired: nillock ownership lost
value: nil
number: nillock ownership lost
list: nillock ownership lost
llen: 1
empty: true



=== TEST 14: compare_expire FFI rejects bad arguments
--- http_config
    lua_shared_dict dict 1m;
--- config
    location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            require "resty.core.shdict"
            local C = ffi.C
            ffi.cdef[[
            int ngx_meta_lua_ffi_shdict_compare_expire(void *zone,
                const unsigned char *key, size_t key_len,
                const unsigned char *value, size_t value_len, long exptime);
            ]]

            local zone = C.ngx_meta_lua_ffi_shdict_udata_to_zone(ngx.shared.dict[1])
            local long_key = string.rep("a", 65536)
            local f = C.ngx_meta_lua_ffi_shdict_compare_expire

            ngx.say("zone: ", f(nil, "k", 1, "v", 1, 0))
            ngx.say("key: ", f(zone, nil, 1, "v", 1, 0))
            ngx.say("empty key: ", f(zone, "", 0, "v", 1, 0))
            ngx.say("long key: ", f(zone, long_key, #long_key, "v", 1, 0))
            ngx.say("value: ", f(zone, "k", 1, nil, 0, 0))
            ngx.say("exptime: ", f(zone, "k", 1, "v", 1, -2))
            ngx.say("missing: ", f(zone, "k", 1, "v", 1, 0))
        }
    }
--- response_body
zone: -1
key: -1
empty key: -1
long key: -1
value: -1
exptime: -1
missing: -5

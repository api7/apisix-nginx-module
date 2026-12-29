use t::APISIX_NGINX 'no_plan';

run_tests();

__DATA__

=== TEST 1: a negative int returned by an FFI function survives a yield
strtol() returns a long, so on x64 the upper half of the register is all ones
--- config
    location = /t {
        content_by_lua_block {
            local ffi = require "ffi"
            local C = ffi.C
            ffi.cdef[[
            int strtol(const char *s, char **e, int base);
            ]]

            local bad = 0
            local function read(s)
                local rc = C.strtol(s, nil, 10)
                if rc == -1 then
                    return
                end

                if rc >= 0 then
                    return
                end

                coroutine.yield()

                if rc ~= -2 then
                    bad = bad + 1
                end
            end

            local co = coroutine.wrap(function()
                for _ = 1, 1000 do
                    read("-2")
                end
            end)

            for _ = 1, 1000 do
                co()
            end

            ngx.say("bad: ", bad)
        }
    }
--- response_body
bad: 0


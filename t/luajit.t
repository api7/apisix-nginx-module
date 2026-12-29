use t::APISIX_NGINX 'no_plan';

run_tests();

__DATA__

=== TEST 1: a negative int returned by an FFI function survives a yield
strtol() returns a long, so on x64 the upper half of the register is all ones.
The raw coroutine functions are needed: the wrappers of ngx_lua hide the bug.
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

                coroutine._yield()

                if rc ~= -2 then
                    bad = bad + 1
                end
            end

            local co = coroutine._wrap(function()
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



=== TEST 2: a negative int returned by an FFI function is passed on by address
buffer.encode() takes its argument as a pointer to a Lua value.
--- config
    location = /t {
        content_by_lua_block {
            local ok, buffer = pcall(require, "string.buffer")
            if not ok then
                ngx.say("bad: 0")
                return
            end

            local ffi = require "ffi"
            local C = ffi.C
            ffi.cdef[[
            int strtol(const char *s, char **e, int base);
            ]]

            local bad = 0
            for _ = 1, 1000 do
                local s = buffer.encode(C.strtol("-2", nil, 10))
                local _, v = pcall(buffer.decode, s)
                if v ~= -2 then
                    bad = bad + 1
                end
            end

            ngx.say("bad: ", bad)
        }
    }
--- response_body
bad: 0

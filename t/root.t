use t::APISIX_NGINX 'no_plan';

no_root_location();
run_tests();

__DATA__

=== TEST 1: "root /" is the file system root
--- config
    location / {
        root /;
    }
--- user_files
>>> foo.txt
hello
--- request eval
"GET $ENV{TEST_NGINX_HTML_DIR}/foo.txt"
--- response_body
hello



=== TEST 2: an empty root is relative to the prefix
--- skip_nginx
2: < 1.31.10
--- config
    location /t {
        root $arg_root;

        if (-f $document_root/html/foo.txt) {
            return 200 "found\n";
        }

        return 200 "not found\n";
    }
--- user_files
>>> foo.txt
hello
--- request
GET /t
--- response_body
found

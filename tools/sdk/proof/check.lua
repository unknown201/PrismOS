-- The Lua check of tools/build_sdk_proof.py, which sends it to the store through the
-- console in pieces (spaces as dollar signs, line ends as at signs), so: neither sign
-- here, and comments on lines of their own.
t = {}
for i = 1, 500 do t[i] = (i * 7919) % 251 end
table.sort(t)
for i = 2, #t do assert(t[i - 1] <= t[i], "sort") end
assert(string.format("%5.2f|%d|%s|%x|%g", math.pi, 42, "s", 255, 1e15) == " 3.14|42|s|ff|1e+15", "format")
assert(math.maxinteger + 1 == math.mininteger and 7 // 2 == 3 and 2 ^ 0.5 == math.sqrt(2) and math.floor(-0.5) == -1, "numbers")
assert(tostring(0.1 + 0.2) == "0.3" and tonumber("0x10") == 16 and math.type(3.0) == "float", "conversions")
assert(("abc"):rep(1000):len() == 3000 and ("hello world"):gsub("o", "0") == "hell0 w0rld" and ("x=1, y=22"):match("y=(%d+)") == "22", "strings")
assert(string.unpack("<i4", string.pack("<i4", -77)) == -77 and utf8.char(228, 8364) == "\xC3\xA4\xE2\x82\xAC", "pack and utf8")
co = coroutine.wrap(function(a) local b = coroutine.yield(a + 1) return b * 2 end)
assert(co(1) == 2 and co(21) == 42, "coroutine")
ok, err = pcall(function() error({code = 7}) end)
assert(not ok and err.code == 7, "error through pcall")
ok, err = pcall(function() local s = nil return s.x end)
assert(not ok and tostring(err):find("nil value"), "runtime error")
name = "lua-proof.txt"
f = assert(io.open(name, "w"))
for i = 1, 100 do f:write(i, "\n") end
assert(f:close())
n = 0
for line in io.lines(name) do n = n + tonumber(line) end
assert(n == 5050, "file read back")
f = assert(io.open(name, "a+"))
assert(f:seek("end") == 292 and f:seek("set", 2) == 2 and f:read("l") == "2", "seek")
f:close()
assert(os.rename(name, name .. ".b") and io.open(name) == nil and os.remove(name .. ".b"), "rename and remove")
assert(io.open("no/such/file") == nil and os.time() > 1700000000 and #os.date("%Y-%m-%d") == 10, "os")
c0 = os.clock()
t0 = os.time()
while os.clock() - c0 < 0.05 and os.time() - t0 < 5 do for i = 1, 100000 do end end
assert(c0 >= 0 and os.clock() - c0 >= 0.05 and os.clock() - c0 < 4, "os.clock: the CPU time of the process")
assert(os.time({year = 2026, month = 12, day = 4, hour = 12}) - os.time({year = 2026, month = 12, day = 3, hour = 12}) == 86400, "mktime")
g = setmetatable({}, {__index = function(_, k) return k * 2 end, __gc = function() end})
assert(g[21] == 42 and load("return 6 * 7")() == 42, "metatables and load")
big = {}
for i = 1, 200000 do big[i] = {i} end
before = collectgarbage("count")
big = nil
collectgarbage()
assert(collectgarbage("count") < before / 2, "collector")
print(string.format("lua proof ok: %s, %d KiB in use, arguments %d", _VERSION, collectgarbage("count") // 1, #arg):upper())

#!/bin/sh
# PostgreSQL on PrismOS, checked from a shell: a new cluster, the server, psql over the
# Unix socket and over TCP, pgbench, a backend killed, the postmaster killed, recovery.
# Each stage says "pg-check: NAME OK"; the last line is "pg-check: OK" or "pg-check: FAIL ...".
# (The service's home folder in the store is where it may write.)
H=${HOME:-/}
export PATH=/bin PGDATA=$H/pgdata PGUSER=postgres PGDATABASE=postgres
LOG=$H/pglog.txt
stage=${1:-all}

fail() { echo "pg-check: FAIL $*"; [ -f $LOG ] && tail -n 30 $LOG; exit 1; }
ok() { echo "pg-check: $* OK"; }
sql() { psql -h /tmp -X -A -t -c "$1"; }

# `run pg-check cut` (tools/test_power_cut.py): rows are committed one by one and each is
# said when its commit has returned; QEMU is killed at some moment; the next start of
# this stage finds the cluster, lets PostgreSQL recover, and says what is there.
if [ "$stage" = cut ]; then
	if [ -f $H/cut-started ]; then
		pg_ctl -D $PGDATA -l $LOG -w -t 120 start || fail "start after the cut"
		echo "pg-cut: have max $(sql "select coalesce(max(id), 0) from cut") count $(sql "select count(*) from cut") recoveries $(grep -c "automatic recovery in progress" $LOG)"
		pg_ctl -D $PGDATA -w -t 60 -m fast stop >/dev/null
		echo "pg-cut: verify done"
		exit 0
	fi
	rm -rf $PGDATA $LOG
	initdb -D $PGDATA -U postgres -A trust --locale=C --encoding=UTF8 >/dev/null || fail initdb
	pg_ctl -D $PGDATA -l $LOG -w -t 60 start >/dev/null || fail "pg_ctl start"
	sql "create table cut(id int primary key, note text)" >/dev/null || fail "create table"
	: > $H/cut-started
	i=0
	while :; do
		i=$((i + 1))
		sql "insert into cut values ($i, repeat('x', 200))" >/dev/null || fail "insert $i"
		echo "pg-cut: committed $i"
	done
fi

if [ "$stage" = all ] || [ "$stage" = init ]; then
	rm -rf $PGDATA $LOG
	initdb -D $PGDATA -U postgres -A trust --locale=C --encoding=UTF8 || fail initdb
	[ -f $PGDATA/PG_VERSION ] || fail "initdb left no PG_VERSION"
	ok initdb
fi
[ "$stage" = init ] && exit 0

pg_ctl -D $PGDATA -l $LOG -w -t 60 start || fail "pg_ctl start"
ok start

v=$(sql "select version()") || fail "psql over the Unix socket"
echo "pg-check: $v"
case "$v" in "PostgreSQL 19.0 on x86_64-prismos"*) ok "psql over the Unix socket" ;; *) fail "version: $v" ;; esac
n=$(PGCONNECT_TIMEOUT=15 psql -h 127.0.0.1 -p 5432 -X -A -t -c "select 6*7") || fail "psql over TCP"
[ "$n" = 42 ] || fail "over TCP: $n"
ok "psql over TCP"

sql "drop table if exists kept; create table kept(id int primary key, note text)" >/dev/null || fail "create table"
sql "insert into kept select g, 'row ' || g from generate_series(1, 1000) g" >/dev/null || fail insert
sql "do \$\$ begin perform 1; raise notice 'plpgsql runs'; end \$\$" 2>&1 | grep -q "plpgsql runs" || fail plpgsql
[ "$(sql "select to_tsvector('english', 'the running dogs') @@ to_tsquery('english', 'run & dog')")" = t ] || fail "text search (snowball)"
[ "$(sql "select convert_to('é', 'LATIN1') = '\\xe9'::bytea")" = t ] || fail "encoding conversion"
ok "tables, plpgsql, text search, conversion"

# Time zones, when the system's data is installed (the `tzdata` package: /usr/share/zoneinfo).
if [ -f /usr/share/zoneinfo/UTC ]; then
	z=$(sql "select (timestamptz '2026-07-01 12:00+00' at time zone 'Europe/Berlin')::text || ' ' || (timestamptz '2026-01-01 12:00+00' at time zone 'America/New_York')::text")
	[ "$z" = "2026-07-01 14:00:00 2026-01-01 07:00:00" ] || fail "time zones: $z"
	z=$(PGTZ=Asia/Tokyo psql -h /tmp -X -A -t -c "select to_char(timestamptz '2026-07-01 12:00+00', 'HH24:MI TZ')")
	[ "$z" = "21:00 JST" ] || fail "a session in another time zone: $z"
	n=$(sql "select count(*) from pg_timezone_names")
	[ "$n" -gt 400 ] || fail "pg_timezone_names has $n rows"
	ok "time zones ($n names)"
else
	echo "pg-check: note: no time zone data installed, zones not checked"
fi

pgbench -h /tmp -i -s 1 -q postgres > $H/pgbench-init.txt 2>&1 || { cat $H/pgbench-init.txt; fail "pgbench -i"; }
pgbench -h /tmp -c 4 -j 2 -T ${PGBENCH_SECONDS:-10} postgres > $H/pgbench.txt 2>&1 || { cat $H/pgbench.txt; fail pgbench; }
grep -E "^tps|number of failed|latency average|number of transactions actually" $H/pgbench.txt | sed 's/^/pg-check: pgbench: /'
grep -q "^tps" $H/pgbench.txt || fail "pgbench printed no rate"
ok pgbench

# A backend killed: the postmaster ends the others, recovers, and takes connections again.
psql -h /tmp -X -c "select pg_sleep(120)" >/dev/null 2>&1 &
sleep 2
victim=$(sql "select pid from pg_stat_activity where query like 'select pg_sleep%' and pid <> pg_backend_pid() limit 1")
[ -n "$victim" ] || fail "no backend to kill"
kill -9 $victim || fail "kill -9 $victim"
sleep 1
tries=0
until [ "$(sql "select count(*) from kept" 2>/dev/null)" = 1000 ]; do
	tries=$((tries + 1)); [ $tries -gt 40 ] && fail "no answer after a backend was killed"
	sleep 1
done
grep -q "was terminated by signal 9" $LOG || fail "the log does not name the killed backend"
ok "kill -9 of a backend (answers again after $tries s)"

# The postmaster killed: committed rows are there after the next start's recovery.
sql "insert into kept values (1001, 'committed just before the kill')" >/dev/null || fail "insert before the kill"
master=$(head -n 1 $PGDATA/postmaster.pid)
kill -9 $master || fail "kill -9 of the postmaster $master"
sleep 3
sql "select 1" >/dev/null 2>&1 && fail "the server still answers after its postmaster was killed"
pg_ctl -D $PGDATA -l $LOG -w -t 60 start || fail "start after the postmaster was killed"
[ "$(sql "select count(*) from kept")" = 1001 ] || fail "rows after recovery: $(sql "select count(*) from kept")"
grep -q "database system was not properly shut down; automatic recovery in progress" $LOG || fail "the log shows no recovery"
ok "kill -9 of the postmaster, recovery"

pg_ctl -D $PGDATA -w -t 60 -m fast stop || fail "pg_ctl stop"
ok stop
echo "pg-check: OK"

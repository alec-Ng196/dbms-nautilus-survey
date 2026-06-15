# mysql_cve_2020_14680.py - crash-first MySQL optimizer grammar.
#
# Target: CVE-2020-14680 class (MySQL Server: Optimizer, <= 8.0.20).
# Public advisories describe repeatable hang/crash DoS in the optimizer, but do
# not provide a PoC. This grammar therefore concentrates on high-validity
# structural patterns that stress optimizer transformations:
#   - derived table merge/materialization
#   - semijoin and IN/EXISTS subquery rewrites
#   - ORDER BY + LIMIT in nested query blocks
#   - GROUP BY/HAVING on derived tables
#   - UNION with outer ORDER BY/LIMIT

ctx.rule("START", "{Program}")

ctx.rule("Program",
    "SET SESSION optimizer_switch='{Opt-Switch}';\n"
    "SET SESSION sql_mode='';\n"
    "{Schema};\n"
    "{Data};\n"
    "{Stress};",
    weight=6.0)
ctx.rule("Program",
    "SET SESSION optimizer_switch='{Opt-Switch}';\n"
    "SET SESSION sql_mode='';\n"
    "{Schema};\n"
    "{Data};\n"
    "{Stress};\n"
    "{Stress};",
    weight=2.0)

ctx.rule("Opt-Switch",
    "derived_merge=on,semijoin=on,materialization=on,subquery_materialization_cost_based=on")
ctx.rule("Opt-Switch",
    "derived_merge=off,semijoin=on,materialization=on,subquery_materialization_cost_based=on")
ctx.rule("Opt-Switch",
    "derived_merge=on,semijoin=off,materialization=on")
ctx.rule("Opt-Switch",
    "derived_merge=on,firstmatch=on,loosescan=on,duplicateweedout=on,materialization=on")

ctx.rule("Schema",
    "CREATE TABLE p ("
    "id INT NOT NULL AUTO_INCREMENT,"
    "a INT,"
    "b INT,"
    "c INT,"
    "d VARCHAR(32),"
    "e DECIMAL(20,4),"
    "PRIMARY KEY(id),"
    "KEY idx_ab(a,b),"
    "KEY idx_ba(b,a),"
    "KEY idx_c(c)"
    ") ENGINE=InnoDB;\n"
    "CREATE TABLE q ("
    "id INT NOT NULL AUTO_INCREMENT,"
    "a INT,"
    "b INT,"
    "c INT,"
    "d VARCHAR(32),"
    "e DECIMAL(20,4),"
    "PRIMARY KEY(id),"
    "KEY idx_ab(a,b),"
    "KEY idx_b(b)"
    ") ENGINE=InnoDB;\n"
    "CREATE TABLE r ("
    "id INT NOT NULL AUTO_INCREMENT,"
    "a INT,"
    "b INT,"
    "c INT,"
    "PRIMARY KEY(id),"
    "KEY idx_abc(a,b,c)"
    ") ENGINE=InnoDB")

ctx.rule("Data",
    "INSERT INTO p(a,b,c,d,e) VALUES {Rows};\n"
    "INSERT INTO q(a,b,c,d,e) VALUES {Rows};\n"
    "INSERT INTO r(a,b,c) VALUES {Rows3}")

ctx.rule("Rows", "{Row},{Row},{Row},{Row},{Row},{Row},{Row},{Row}")
ctx.rule("Rows", "{Row},{Row},{Row},{Row},{Row},{Row},{Row},{Row},{Row},{Row},{Row},{Row}")
ctx.rule("Rows3", "{Row3},{Row3},{Row3},{Row3},{Row3},{Row3},{Row3},{Row3}")

ctx.rule("Row", "({Int},{Int},{Int},{Str},{Dec})")
ctx.rule("Row", "(NULL,{Int},{Int},{Str},{Dec})")
ctx.rule("Row", "({BigInt},{Int},{Int},{Str},{Dec})")
ctx.rule("Row3", "({Int},{Int},{Int})")
ctx.rule("Row3", "({BigInt},{Int},{Int})")

# ============================================================
# Optimizer stress forms
# ============================================================

ctx.rule("Stress", "{DerivedMergeOrderLimit}", weight=5.0)
ctx.rule("Stress", "{InSubqueryOrderLimit}", weight=4.0)
ctx.rule("Stress", "{ExistsCorrelatedOrderLimit}", weight=4.0)
ctx.rule("Stress", "{JoinDerivedGroupLimit}", weight=3.0)
ctx.rule("Stress", "{UnionNestedOrderLimit}", weight=2.5)
ctx.rule("Stress", "{ScalarSubquerySort}", weight=2.0)
ctx.rule("Stress", "{ExplainStress}", weight=1.0)

ctx.rule("DerivedMergeOrderLimit",
    "SELECT /*+ {MergeHint}(dt) */ {OuterSelectList} "
    "FROM ({InnerSelect} {OrderLimit}) AS dt "
    "WHERE {DtPred} {OuterOrderLimit}")
ctx.rule("DerivedMergeOrderLimit",
    "SELECT /*+ {MergeHint}(dt) */ COUNT(*) "
    "FROM ({GroupedInnerSelect} {OrderLimit}) AS dt "
    "WHERE {DtPred} {OuterOrderLimit}")

ctx.rule("InSubqueryOrderLimit",
    "SELECT {PSelectList} FROM p "
    "WHERE p.a IN (SELECT q.a FROM q WHERE {QPred} {OrderLimit}) "
    "AND p.b {Cmp} (SELECT {Agg} FROM q WHERE q.a <=> p.a {OrderLimitOne}) "
    "{OuterOrderLimit}")
ctx.rule("InSubqueryOrderLimit",
    "SELECT {PSelectList} FROM p "
    "WHERE (p.a,p.b) IN (SELECT q.a,q.b FROM q WHERE {QPred} {OrderLimit}) "
    "{OuterOrderLimit}")

ctx.rule("ExistsCorrelatedOrderLimit",
    "SELECT {PSelectList} FROM p "
    "WHERE EXISTS (SELECT 1 FROM q WHERE q.a <=> p.a AND {QPred} {OrderLimit}) "
    "AND p.c {Cmp} (SELECT {Scalar} FROM q WHERE q.b <=> p.b {OrderLimitOne}) "
    "{OuterOrderLimit}")
ctx.rule("ExistsCorrelatedOrderLimit",
    "SELECT {PSelectList} FROM p "
    "WHERE NOT EXISTS (SELECT 1 FROM q WHERE q.a = p.a AND q.b {Cmp} p.b {OrderLimit}) "
    "{OuterOrderLimit}")

ctx.rule("JoinDerivedGroupLimit",
    "SELECT {OuterSelectList} FROM p "
    "JOIN ({GroupedInnerSelect} {OrderLimit}) AS dt "
    "ON dt.a <=> p.a WHERE {DtPred} {OuterOrderLimit}")
ctx.rule("JoinDerivedGroupLimit",
    "SELECT STRAIGHT_JOIN {OuterSelectList} FROM "
    "({InnerSelect} {OrderLimit}) AS dt JOIN q ON dt.a <=> q.a "
    "WHERE {DtPred} {OuterOrderLimit}")

ctx.rule("UnionNestedOrderLimit",
    "(SELECT a,b,c FROM p WHERE {PPred} {OrderLimit}) "
    "UNION ALL "
    "(SELECT a,b,c FROM q WHERE {QPred} {OrderLimit}) "
    "{OuterOrderLimit}")
ctx.rule("UnionNestedOrderLimit",
    "SELECT * FROM ("
    "(SELECT a,b,c FROM p WHERE {PPred} {OrderLimit}) "
    "UNION DISTINCT "
    "(SELECT a,b,c FROM q WHERE {QPred} {OrderLimit})"
    ") AS u {OuterOrderLimit}")

ctx.rule("ScalarSubquerySort",
    "SELECT p.a, p.b, "
    "(SELECT {Scalar} FROM q WHERE q.a <=> p.a {OrderLimitOne}) AS sq "
    "FROM p WHERE {PPred} {OuterOrderLimit}")
ctx.rule("ScalarSubquerySort",
    "SELECT p.a FROM p WHERE p.b {Cmp} "
    "(SELECT {Scalar} FROM q WHERE q.c {Cmp} p.c {OrderLimitOne}) "
    "{OuterOrderLimit}")

ctx.rule("ExplainStress", "EXPLAIN FORMAT=JSON {Stress}", weight=0.3)

ctx.rule("InnerSelect",
    "SELECT a,b,c,id FROM q WHERE {QPred}")
ctx.rule("InnerSelect",
    "SELECT q.a,q.b,q.c,q.id FROM q JOIN r ON q.a <=> r.a WHERE {QPred}")
ctx.rule("InnerSelect",
    "SELECT a,b,c,id FROM q WHERE q.a IN (SELECT r.a FROM r WHERE {RPred} {OrderLimitOne})")

ctx.rule("GroupedInnerSelect",
    "SELECT a,b,COUNT(*) AS c,MIN(id) AS id FROM q WHERE {QPred} GROUP BY a,b HAVING {HavingPred}")
ctx.rule("GroupedInnerSelect",
    "SELECT q.a,q.b,COUNT(*) AS c,MAX(q.id) AS id FROM q JOIN r ON q.b <=> r.b "
    "WHERE {QPred} GROUP BY q.a,q.b HAVING {HavingPred}")

# ============================================================
# Clauses and terms
# ============================================================

ctx.rule("OrderLimit", "ORDER BY {OrderTerm} LIMIT {Limit}", weight=4.0)
ctx.rule("OrderLimit", "ORDER BY {OrderTerm},{OrderTerm} LIMIT {Limit}", weight=3.0)
ctx.rule("OrderLimit", "ORDER BY {OrderTerm} LIMIT {Limit} OFFSET {Limit}", weight=2.0)
ctx.rule("OrderLimitOne", "ORDER BY {OrderTerm} LIMIT 1")

ctx.rule("OuterOrderLimit", "")
ctx.rule("OuterOrderLimit", "ORDER BY {OrderTerm} LIMIT {Limit}", weight=3.0)
ctx.rule("OuterOrderLimit", "ORDER BY {OrderTerm},{OrderTerm} LIMIT {Limit}", weight=2.0)

ctx.rule("OrderTerm", "a")
ctx.rule("OrderTerm", "b")
ctx.rule("OrderTerm", "c")
ctx.rule("OrderTerm", "id")
ctx.rule("OrderTerm", "a+b")
ctx.rule("OrderTerm", "COALESCE(a,b)")
ctx.rule("OrderTerm", "RAND()", weight=0.3)

ctx.rule("Limit", "0")
ctx.rule("Limit", "1", weight=4.0)
ctx.rule("Limit", "2")
ctx.rule("Limit", "7")
ctx.rule("Limit", "18446744073709551615", weight=0.4)

ctx.rule("OuterSelectList", "dt.a,dt.b,dt.c")
ctx.rule("OuterSelectList", "dt.a,COUNT(*)")
ctx.rule("OuterSelectList", "p.a,p.b,dt.c")
ctx.rule("PSelectList", "p.a,p.b,p.c")
ctx.rule("PSelectList", "p.*")

ctx.rule("PPred", "p.a {Cmp} {Int}")
ctx.rule("PPred", "p.b IS NOT NULL")
ctx.rule("PPred", "p.c BETWEEN {Int} AND {Int}")
ctx.rule("PPred", "p.a <=> {Int} OR p.b {Cmp} {Int}")

ctx.rule("QPred", "q.a {Cmp} {Int}")
ctx.rule("QPred", "q.b IS NOT NULL")
ctx.rule("QPred", "q.c BETWEEN {Int} AND {Int}")
ctx.rule("QPred", "q.a <=> {Int} OR q.b {Cmp} {Int}")
ctx.rule("QPred", "a {Cmp} {Int}")
ctx.rule("QPred", "b IS NOT NULL")

ctx.rule("RPred", "r.a {Cmp} {Int}")
ctx.rule("RPred", "r.b BETWEEN {Int} AND {Int}")

ctx.rule("DtPred", "dt.a IS NOT NULL")
ctx.rule("DtPred", "dt.b {Cmp} {Int}")
ctx.rule("DtPred", "dt.c BETWEEN {Int} AND {BigInt}")
ctx.rule("DtPred", "dt.a <=> {Int} OR dt.b {Cmp} {Int}")

ctx.rule("HavingPred", "COUNT(*) {Cmp} {Int}")
ctx.rule("HavingPred", "MIN(id) {Cmp} {Int}")
ctx.rule("HavingPred", "COUNT(*) {Cmp} (SELECT COUNT(*) FROM p WHERE {PPred})")

ctx.rule("Agg", "COUNT(*)")
ctx.rule("Agg", "MIN(q.b)")
ctx.rule("Agg", "MAX(q.c)")
ctx.rule("Agg", "SUM(q.a)")

ctx.rule("Scalar", "q.a")
ctx.rule("Scalar", "q.b")
ctx.rule("Scalar", "q.c")
ctx.rule("Scalar", "COUNT(*)")
ctx.rule("Scalar", "MIN(q.a)")
ctx.rule("Scalar", "MAX(q.b)")

ctx.rule("MergeHint", "MERGE")
ctx.rule("MergeHint", "NO_MERGE")

ctx.rule("Cmp", "=")
ctx.rule("Cmp", "<=>")
ctx.rule("Cmp", "<")
ctx.rule("Cmp", "<=")
ctx.rule("Cmp", ">")
ctx.rule("Cmp", ">=")
ctx.rule("Cmp", "!=")

ctx.rule("Int", "0")
ctx.rule("Int", "1")
ctx.rule("Int", "2")
ctx.rule("Int", "3")
ctx.rule("Int", "7")
ctx.rule("Int", "11")
ctx.rule("Int", "-1")
ctx.rule("BigInt", "2147483647")
ctx.rule("BigInt", "2147483648")
ctx.rule("BigInt", "-2147483648")
ctx.rule("BigInt", "9223372036854775807")

ctx.rule("Dec", "0.0")
ctx.rule("Dec", "1.5")
ctx.rule("Dec", "-1.5")
ctx.rule("Dec", "99999.9999")

ctx.rule("Str", "'a'")
ctx.rule("Str", "'b'")
ctx.rule("Str", "''")

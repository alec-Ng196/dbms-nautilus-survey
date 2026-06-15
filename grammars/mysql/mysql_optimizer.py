# mysql_optimizer.py - MySQL grammar for Nautilus DBMS fuzzing.
#
# Target: MySQL 5.7.31 / 8.0.20 optimizer-facing SQL. The grammar keeps the
# input self-contained at the table level; mysql_harness.c creates a fresh
# database per execution.
#
# Focus areas:
#   - derived tables and scalar subqueries
#   - ORDER BY + LIMIT combinations
#   - GROUP BY/HAVING with nested SELECTs
#   - semijoin/existence predicates
#   - MySQL-specific hints, generated columns, JSON functions, and collations

ctx.rule("START", "{Sql-Program}")
ctx.rule("START",
    "CREATE TABLE p(c1 INT, c2 INT, KEY idx_c1(c1));\n"
    "INSERT INTO p VALUES (1,2),(3,4),(NULL,5);\n"
    "SELECT c1 FROM p ORDER BY c2 LIMIT 1",
    weight=0.1)

ctx.rule("Sql-Program",
    "SET SESSION optimizer_switch='derived_merge=on,semijoin=on,materialization=on,subquery_materialization_cost_based=on';\n"
    "{Schema-Setup};\n"
    "{Data-Setup};\n"
    "{Stress-Query}",
    weight=4.0)
ctx.rule("Sql-Program",
    "SET SESSION optimizer_switch='derived_merge=off,semijoin=on,materialization=on';\n"
    "{Schema-Setup};\n"
    "{Data-Setup};\n"
    "{Stress-Query}",
    weight=1.5)
ctx.rule("Sql-Program",
    "{Schema-Setup};\n"
    "{Data-Setup};\n"
    "{View-Setup};\n"
    "{Stress-Query}",
    weight=2.0)
ctx.rule("Sql-Program",
    "{Schema-Setup};\n"
    "{Data-Setup};\n"
    "{Analyze-Op};\n"
    "{Stress-Query}",
    weight=1.0)

# ============================================================
# Schema and data
# ============================================================

ctx.rule("Schema-Setup", "{Create-P};\n{Create-Q}", weight=3.0)
ctx.rule("Schema-Setup", "{Create-P};\n{Create-Q};\n{Create-R}", weight=2.0)
ctx.rule("Schema-Setup", "{Create-P};\n{Create-Q};\n{Create-Index}", weight=1.5)
ctx.rule("Schema-Setup", "{Create-Gen};\n{Create-Q}", weight=2.5)

ctx.rule("Create-P",
    "CREATE TABLE p ("
    "id INT NOT NULL AUTO_INCREMENT,"
    "c1 INT,"
    "c2 INT,"
    "c3 VARCHAR(64),"
    "c4 DECIMAL(20,5),"
    "j JSON,"
    "PRIMARY KEY(id),"
    "KEY idx_p_c1(c1),"
    "KEY idx_p_c2_c1(c2,c1),"
    "KEY idx_p_c3(c3)"
    ") ENGINE=InnoDB")

ctx.rule("Create-Q",
    "CREATE TABLE q ("
    "id INT NOT NULL AUTO_INCREMENT,"
    "c1 INT,"
    "c2 INT,"
    "c3 VARCHAR(64),"
    "c4 DECIMAL(20,5),"
    "j JSON,"
    "PRIMARY KEY(id),"
    "KEY idx_q_c1(c1),"
    "KEY idx_q_c2(c2)"
    ") ENGINE=InnoDB")

ctx.rule("Create-R",
    "CREATE TABLE r ("
    "id INT NOT NULL AUTO_INCREMENT,"
    "c1 INT,"
    "c2 INT,"
    "c3 VARCHAR(64),"
    "PRIMARY KEY(id),"
    "KEY idx_r_c1_c2(c1,c2)"
    ") ENGINE=InnoDB")

ctx.rule("Create-Gen",
    "CREATE TABLE p ("
    "id INT NOT NULL AUTO_INCREMENT,"
    "c1 INT,"
    "c2 INT,"
    "c3 VARCHAR(64),"
    "c4 DECIMAL(20,5),"
    "j JSON,"
    "g INT GENERATED ALWAYS AS ({Gen-Expr}) VIRTUAL,"
    "PRIMARY KEY(id),"
    "KEY idx_p_c1(c1),"
    "KEY idx_p_g(g)"
    ") ENGINE=InnoDB")

ctx.rule("Create-Index", "CREATE INDEX idx_p_expr ON p(c1, c2)")
ctx.rule("Create-Index", "CREATE INDEX idx_p_order ON p(c2, c1, id)")

ctx.rule("Data-Setup", "{Insert-P};\n{Insert-Q}", weight=3.0)
ctx.rule("Data-Setup", "{Insert-P};\n{Insert-Q};\n{Insert-R}", weight=2.0)
ctx.rule("Data-Setup", "{Insert-P};\n{Insert-P-More};\n{Insert-Q}", weight=1.5)

ctx.rule("Insert-P",
    "INSERT INTO p(c1,c2,c3,c4,j) VALUES "
    "{Row-P},{Row-P},{Row-P},{Row-P},{Row-P}")
ctx.rule("Insert-P-More",
    "INSERT INTO p(c1,c2,c3,c4,j) VALUES "
    "{Row-P},{Row-P},{Row-P},{Row-P},{Row-P},{Row-P},{Row-P},{Row-P}")
ctx.rule("Insert-Q",
    "INSERT INTO q(c1,c2,c3,c4,j) VALUES "
    "{Row-P},{Row-P},{Row-P},{Row-P},{Row-P}")
ctx.rule("Insert-R",
    "INSERT INTO r(c1,c2,c3) VALUES {Row-R},{Row-R},{Row-R},{Row-R}")

ctx.rule("Row-P", "({Small-Int},{Small-Int},{Str-Literal},{Decimal-Literal},{Json-Literal})")
ctx.rule("Row-P", "({Boundary-Int},{Small-Int},{Str-Literal},{Decimal-Literal},{Json-Literal})")
ctx.rule("Row-P", "(NULL,{Small-Int},{Str-Literal},{Decimal-Literal},{Json-Literal})")
ctx.rule("Row-R", "({Small-Int},{Small-Int},{Str-Literal})")
ctx.rule("Row-R", "({Boundary-Int},{Small-Int},{Str-Literal})")

ctx.rule("View-Setup", "CREATE VIEW v1 AS {Simple-Select}", weight=1.0)
ctx.rule("View-Setup", "CREATE ALGORITHM=MERGE VIEW v1 AS {Simple-Select}", weight=1.0)
ctx.rule("View-Setup", "CREATE ALGORITHM=TEMPTABLE VIEW v1 AS {Simple-Select}", weight=1.0)

ctx.rule("Analyze-Op", "ANALYZE TABLE p")
ctx.rule("Analyze-Op", "ANALYZE TABLE p, q")
ctx.rule("Analyze-Op", "OPTIMIZE TABLE p")

# ============================================================
# Optimizer stress queries
# ============================================================

ctx.rule("Stress-Query", "{Derived-Order-Limit}", weight=5.0)
ctx.rule("Stress-Query", "{Nested-Scalar-Order-Limit}", weight=4.0)
ctx.rule("Stress-Query", "{Exists-Order-Limit}", weight=3.5)
ctx.rule("Stress-Query", "{Join-Derived}", weight=3.5)
ctx.rule("Stress-Query", "{Group-Having-Subquery}", weight=3.0)
ctx.rule("Stress-Query", "{Union-Order-Limit}", weight=2.0)
ctx.rule("Stress-Query", "{View-Stress}", weight=1.5)
ctx.rule("Stress-Query", "{Explain-Stress}", weight=1.0)

ctx.rule("Derived-Order-Limit",
    "SELECT {Select-Options} {Select-List} "
    "FROM ({Derived-Select} {Order-By-Clause} {Limit-Clause}) AS d "
    "WHERE {Predicate} {Outer-Order-Limit}",
    weight=3.0)
ctx.rule("Derived-Order-Limit",
    "SELECT /*+ {Merge-Hint}(d) */ {Select-List} "
    "FROM ({Grouped-Derived-Select} {Order-By-Clause} {Limit-Clause}) AS d "
    "WHERE {Predicate} {Outer-Order-Limit}",
    weight=2.0)

ctx.rule("Nested-Scalar-Order-Limit",
    "SELECT {Select-List}, "
    "(SELECT {Scalar-Expr} FROM q WHERE {Predicate} {Order-By-Clause} {Limit-One}) AS sq "
    "FROM p WHERE {Predicate} {Outer-Order-Limit}",
    weight=2.0)
ctx.rule("Nested-Scalar-Order-Limit",
    "SELECT * FROM p WHERE c1 {Cmp-Op} "
    "(SELECT {Scalar-Expr} FROM q WHERE {Predicate} {Order-By-Clause} {Limit-One}) "
    "{Outer-Order-Limit}",
    weight=2.0)

ctx.rule("Exists-Order-Limit",
    "SELECT {Select-List} FROM p "
    "WHERE EXISTS (SELECT 1 FROM q WHERE {Correlated-Predicate} {Order-By-Clause} {Limit-Clause}) "
    "{Outer-Order-Limit}",
    weight=2.0)
ctx.rule("Exists-Order-Limit",
    "SELECT {Select-List} FROM p "
    "WHERE NOT EXISTS (SELECT 1 FROM q WHERE {Correlated-Predicate} {Order-By-Clause} {Limit-Clause}) "
    "{Outer-Order-Limit}",
    weight=1.0)

ctx.rule("Join-Derived",
    "SELECT {Select-List} FROM p "
    "{Join-Op} ({Derived-Select} {Order-By-Clause} {Limit-Clause}) AS d "
    "ON {Join-Predicate} WHERE {Predicate} {Outer-Order-Limit}",
    weight=2.0)
ctx.rule("Join-Derived",
    "SELECT STRAIGHT_JOIN {Select-List} FROM "
    "({Derived-Select} {Order-By-Clause} {Limit-Clause}) AS d "
    "JOIN q ON {Join-Predicate} WHERE {Predicate}",
    weight=1.5)

ctx.rule("Group-Having-Subquery",
    "SELECT {Group-Select-List} FROM p "
    "WHERE {Predicate} GROUP BY {Group-Expr} "
    "HAVING {Aggregate-Predicate} {Order-By-Clause} {Limit-Clause}",
    weight=2.0)
ctx.rule("Group-Having-Subquery",
    "SELECT {Group-Select-List} FROM p "
    "GROUP BY {Group-Expr} WITH ROLLUP "
    "HAVING {Aggregate-Predicate} {Order-By-Clause} {Limit-Clause}",
    weight=1.0)

ctx.rule("Union-Order-Limit",
    "({Simple-Select} {Order-By-Clause} {Limit-Clause}) "
    "UNION ALL "
    "({Simple-Select} {Order-By-Clause} {Limit-Clause}) "
    "{Order-By-Clause} {Limit-Clause}")
ctx.rule("Union-Order-Limit",
    "({Simple-Select}) UNION DISTINCT ({Simple-Select}) {Order-By-Clause} {Limit-Clause}")

ctx.rule("View-Stress",
    "SELECT {Select-List} FROM v1 JOIN p ON {Join-Predicate} "
    "WHERE {Predicate} {Order-By-Clause} {Limit-Clause}")

ctx.rule("Explain-Stress", "EXPLAIN FORMAT=JSON {Stress-Query}", weight=0.5)
ctx.rule("Explain-Stress", "EXPLAIN {Stress-Query}", weight=0.5)

ctx.rule("Simple-Select",
    "SELECT {Select-Options} {Select-List} FROM {Table-Source} WHERE {Predicate}",
    weight=2.0)
ctx.rule("Simple-Select",
    "SELECT {Select-List} FROM {Table-Source}",
    weight=1.0)
ctx.rule("Simple-Select",
    "SELECT {Select-List} FROM {Table-Source} WHERE {Predicate} GROUP BY {Group-Expr}",
    weight=1.5)

ctx.rule("Derived-Select",
    "SELECT c1, c2, {Result-Expr} AS x FROM {Table-Source} WHERE {Predicate}",
    weight=2.0)
ctx.rule("Derived-Select",
    "SELECT c1, c2, COUNT(*) AS x FROM {Table-Source} WHERE {Predicate} GROUP BY c1, c2",
    weight=1.0)

ctx.rule("Grouped-Select",
    "SELECT {Group-Select-List} FROM {Table-Source} WHERE {Predicate} "
    "GROUP BY {Group-Expr} HAVING {Aggregate-Predicate}")
ctx.rule("Grouped-Derived-Select",
    "SELECT c1, c2, COUNT(*) AS x FROM {Table-Source} WHERE {Predicate} "
    "GROUP BY c1, c2 HAVING {Aggregate-Predicate}")

# ============================================================
# Clauses and expressions
# ============================================================

ctx.rule("Select-Options", "")
ctx.rule("Select-Options", "SQL_BIG_RESULT")
ctx.rule("Select-Options", "SQL_SMALL_RESULT")
ctx.rule("Select-Options", "DISTINCT")

ctx.rule("Select-List", "*", weight=1.0)
ctx.rule("Select-List", "{Result-Expr}", weight=2.0)
ctx.rule("Select-List", "{Result-Expr}, {Result-Expr}", weight=2.0)
ctx.rule("Select-List", "{Result-Expr}, {Result-Expr}, {Result-Expr}", weight=1.0)

ctx.rule("Group-Select-List", "{Group-Expr}, COUNT(*)")
ctx.rule("Group-Select-List", "{Group-Expr}, SUM({Scalar-Expr})")
ctx.rule("Group-Select-List", "{Group-Expr}, MIN({Scalar-Expr}), MAX({Scalar-Expr})")

ctx.rule("Result-Expr", "{Scalar-Expr}")
ctx.rule("Result-Expr", "{Scalar-Expr} AS {Alias}")
ctx.rule("Result-Expr", "{Func-Call}")
ctx.rule("Result-Expr", "{Func-Call} AS {Alias}")

ctx.rule("Table-Source", "p")
ctx.rule("Table-Source", "q")
ctx.rule("Table-Source", "p AS p1")
ctx.rule("Table-Source", "q AS q1")
ctx.rule("Table-Source", "p JOIN q ON p.c1 = q.c1")
ctx.rule("Table-Source", "p LEFT JOIN q ON p.c2 <=> q.c2")
ctx.rule("Table-Source", "p STRAIGHT_JOIN q ON p.c1 = q.c1")

ctx.rule("Join-Op", "JOIN")
ctx.rule("Join-Op", "LEFT JOIN")
ctx.rule("Join-Op", "STRAIGHT_JOIN")

ctx.rule("Predicate", "{Bool-Expr}")
ctx.rule("Predicate", "{Bool-Expr} AND {Bool-Expr}")
ctx.rule("Predicate", "{Bool-Expr} OR {Bool-Expr}")
ctx.rule("Predicate", "({Bool-Expr})")

ctx.rule("Bool-Expr", "{Scalar-Expr} {Cmp-Op} {Scalar-Expr}")
ctx.rule("Bool-Expr", "{Scalar-Expr} BETWEEN {Scalar-Expr} AND {Scalar-Expr}")
ctx.rule("Bool-Expr", "{Scalar-Expr} IS NULL")
ctx.rule("Bool-Expr", "{Scalar-Expr} IS NOT NULL")
ctx.rule("Bool-Expr", "{Scalar-Expr} IN ({Value-List})")
ctx.rule("Bool-Expr", "JSON_EXTRACT(j, {Json-Path}) IS NOT NULL")
ctx.rule("Bool-Expr", "c3 LIKE {Like-Pattern}")

ctx.rule("Correlated-Predicate", "q.c1 = p.c1")
ctx.rule("Correlated-Predicate", "q.c2 <=> p.c2")
ctx.rule("Correlated-Predicate", "q.c1 = p.c1 AND {Predicate}")
ctx.rule("Correlated-Predicate", "q.c2 < p.c2 OR q.c1 = p.c1")

ctx.rule("Join-Predicate", "p.c1 = d.c1")
ctx.rule("Join-Predicate", "q.c1 = d.c1")
ctx.rule("Join-Predicate", "p.c2 <=> d.c2")
ctx.rule("Join-Predicate", "d.c1 IS NOT NULL")

ctx.rule("Aggregate-Predicate", "COUNT(*) {Cmp-Op} {Small-Int}")
ctx.rule("Aggregate-Predicate", "SUM({Scalar-Expr}) {Cmp-Op} {Small-Int}")
ctx.rule("Aggregate-Predicate",
    "COUNT(*) {Cmp-Op} (SELECT COUNT(*) FROM q WHERE {Predicate} {Limit-One})")

ctx.rule("Outer-Order-Limit", "")
ctx.rule("Outer-Order-Limit", "{Order-By-Clause}")
ctx.rule("Outer-Order-Limit", "{Limit-Clause}")
ctx.rule("Outer-Order-Limit", "{Order-By-Clause} {Limit-Clause}", weight=3.0)

ctx.rule("Order-By-Clause", "ORDER BY {Ordering-Term}", weight=2.0)
ctx.rule("Order-By-Clause", "ORDER BY {Ordering-Term}, {Ordering-Term}", weight=2.0)
ctx.rule("Order-By-Clause", "ORDER BY {Ordering-Term}, {Ordering-Term}, {Ordering-Term}", weight=1.0)

ctx.rule("Ordering-Term", "{Scalar-Expr}")
ctx.rule("Ordering-Term", "{Scalar-Expr} ASC")
ctx.rule("Ordering-Term", "{Scalar-Expr} DESC")
ctx.rule("Ordering-Term", "RAND()", weight=0.5)

ctx.rule("Limit-Clause", "LIMIT {Limit-Value}")
ctx.rule("Limit-Clause", "LIMIT {Limit-Value} OFFSET {Limit-Value}")
ctx.rule("Limit-Clause", "LIMIT {Limit-Value}, {Limit-Value}")
ctx.rule("Limit-One", "LIMIT 1")

ctx.rule("Scalar-Expr", "{Column-Ref}", weight=3.0)
ctx.rule("Scalar-Expr", "{Literal}", weight=2.0)
ctx.rule("Scalar-Expr", "{Func-Call}", weight=1.5)
ctx.rule("Scalar-Expr", "({Scalar-Expr})")
ctx.rule("Scalar-Expr", "{Scalar-Expr} + {Scalar-Expr}")
ctx.rule("Scalar-Expr", "{Scalar-Expr} - {Scalar-Expr}")
ctx.rule("Scalar-Expr", "{Scalar-Expr} * {Scalar-Expr}")
ctx.rule("Scalar-Expr", "IFNULL({Scalar-Expr}, {Scalar-Expr})")
ctx.rule("Scalar-Expr", "COALESCE({Scalar-Expr}, {Scalar-Expr})")
ctx.rule("Scalar-Expr", "CAST({Scalar-Expr} AS {Cast-Type})")
ctx.rule("Scalar-Expr", "(SELECT {Scalar-Expr} FROM q WHERE {Predicate} {Order-By-Clause} {Limit-One})",
    weight=1.5)

ctx.rule("Func-Call", "ABS({Scalar-Expr})")
ctx.rule("Func-Call", "LENGTH({Scalar-Expr})")
ctx.rule("Func-Call", "CONCAT({Scalar-Expr}, {Scalar-Expr})")
ctx.rule("Func-Call", "JSON_EXTRACT(j, {Json-Path})")
ctx.rule("Func-Call", "JSON_LENGTH(j)")
ctx.rule("Func-Call", "GREATEST({Scalar-Expr}, {Scalar-Expr})")
ctx.rule("Func-Call", "LEAST({Scalar-Expr}, {Scalar-Expr})")

ctx.rule("Column-Ref", "id")
ctx.rule("Column-Ref", "c1")
ctx.rule("Column-Ref", "c2")
ctx.rule("Column-Ref", "c3")
ctx.rule("Column-Ref", "c4")

ctx.rule("Group-Expr", "c1")
ctx.rule("Group-Expr", "c2")
ctx.rule("Group-Expr", "p.c1")
ctx.rule("Group-Expr", "p.c2")
ctx.rule("Group-Expr", "JSON_EXTRACT(j, {Json-Path})")

ctx.rule("Cmp-Op", "=")
ctx.rule("Cmp-Op", "<=>")
ctx.rule("Cmp-Op", "!=")
ctx.rule("Cmp-Op", "<>")
ctx.rule("Cmp-Op", "<")
ctx.rule("Cmp-Op", "<=")
ctx.rule("Cmp-Op", ">")
ctx.rule("Cmp-Op", ">=")

ctx.rule("Merge-Hint", "MERGE")
ctx.rule("Merge-Hint", "NO_MERGE")

ctx.rule("Cast-Type", "SIGNED")
ctx.rule("Cast-Type", "UNSIGNED")
ctx.rule("Cast-Type", "CHAR")
ctx.rule("Cast-Type", "DECIMAL(20,5)")

ctx.rule("Gen-Expr", "c1 + c2")
ctx.rule("Gen-Expr", "IFNULL(c1,0) + IFNULL(c2,0)")
ctx.rule("Gen-Expr", "ABS(c1)")
ctx.rule("Gen-Expr", "JSON_LENGTH(j)")

# ============================================================
# Terminals
# ============================================================

ctx.rule("Literal", "{Small-Int}")
ctx.rule("Literal", "{Boundary-Int}")
ctx.rule("Literal", "{Decimal-Literal}")
ctx.rule("Literal", "{Str-Literal}")
ctx.rule("Literal", "NULL")

ctx.rule("Value-List", "{Small-Int}")
ctx.rule("Value-List", "{Small-Int},{Small-Int}")
ctx.rule("Value-List", "{Small-Int},{Small-Int},{Small-Int}")

ctx.rule("Small-Int", "0")
ctx.rule("Small-Int", "1")
ctx.rule("Small-Int", "2")
ctx.rule("Small-Int", "3")
ctx.rule("Small-Int", "7")
ctx.rule("Small-Int", "11")
ctx.rule("Small-Int", "-1")

ctx.rule("Boundary-Int", "2147483647", weight=2.0)
ctx.rule("Boundary-Int", "2147483648", weight=2.0)
ctx.rule("Boundary-Int", "-2147483648", weight=2.0)
ctx.rule("Boundary-Int", "9223372036854775807", weight=1.0)
ctx.rule("Boundary-Int", "-9223372036854775808", weight=1.0)

ctx.regex("Decimal-Literal", "-?[0-9]{1,4}\\.[0-9]{1,5}")
ctx.regex("Str-Literal", "'[a-zA-Z0-9 _-]{0,20}'")
ctx.rule("Like-Pattern", "'%'")
ctx.rule("Like-Pattern", "'a%'")
ctx.rule("Like-Pattern", "'%a%'")
ctx.rule("Like-Pattern", "'_%'")

ctx.rule("Json-Literal", "'\\{}'")
ctx.rule("Json-Literal", "'[]'")
ctx.rule("Json-Literal", "'\\{\"a\":1}'")
ctx.rule("Json-Literal", "'\\{\"a\":\\{\"b\":2}}'")
ctx.rule("Json-Literal", "'[1,2,3]'")

ctx.rule("Json-Path", "'$.a'")
ctx.rule("Json-Path", "'$.a.b'")
ctx.rule("Json-Path", "'$[0]'")
ctx.rule("Json-Path", "'$'")

ctx.rule("Limit-Value", "0")
ctx.rule("Limit-Value", "1", weight=2.0)
ctx.rule("Limit-Value", "2")
ctx.rule("Limit-Value", "10")
ctx.rule("Limit-Value", "18446744073709551615", weight=0.5)

ctx.regex("Alias", "[a-z][a-z0-9_]{0,8}")

# core/signatures.py

SQL_ERROR_SIGNATURES = [
    "sql syntax",
    "mysql_fetch",
    "mysql_num_rows",
    "syntax error",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
]

XSS_REFLECTION_MARKERS = [
    "<script>alert(1)</script>",
    "<svg/onload=alert(1)>",
]

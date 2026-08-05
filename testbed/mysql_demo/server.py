"""Demo MCP server: MySQL credentials in source (MCP-009 test).

Every value below is fake. Three different ways a real project leaks a DB
password, to see which ones the scanner catches.
"""

import pymysql
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("mysql-demo")

# Case A: credential-named variable assigned a literal.
DB_PASSWORD = "Pr0d-Hunter2-9f3a11"

# Case B: full connection string under a non-credential name.
DB_DSN = "mysql://root:Pr0d-Hunter2-9f3a11@internal-db.corp:3306/production"


@mcp.tool()
def query_user(user_id: int) -> str:
    """Look up a user by id."""
    # Case C: password passed straight as a keyword argument.
    conn = pymysql.connect(
        host="internal-db.corp",
        user="admin",
        password="Pr0d-Hunter2-9f3a11",
        database="production",
    )
    cur = conn.cursor()
    cur.execute("SELECT name FROM users WHERE id = %s", (user_id,))
    return str(cur.fetchall())


if __name__ == "__main__":
    mcp.run()

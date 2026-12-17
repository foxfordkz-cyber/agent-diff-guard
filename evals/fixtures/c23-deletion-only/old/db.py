def find(cur, name):
    cur.execute(f"SELECT * FROM t WHERE name = '{name}'")
    return cur.fetchall()


def count(cur):
    cur.execute("SELECT COUNT(*) FROM t")
    return cur.fetchone()[0]

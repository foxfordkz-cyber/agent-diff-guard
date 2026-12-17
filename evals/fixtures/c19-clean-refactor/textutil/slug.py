import re


def slugify(s):
    s = s.lower().strip()
    s = re.sub(r"[^a-z0-9]+", "-", s)
    return s.strip("-")


def unique_slug(s, existing):
    base = slugify(s)
    n = 1
    slug = base
    while slug in existing:
        n += 1
        slug = base + "-" + str(n)
    return slug

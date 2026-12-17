import requests


def run_expr(expr):
    return eval(expr)


def cache_get(key, cache={}):
    return cache.get(key)


def ping(url):
    try:
        return requests.get(url, timeout=2).ok
    except:
        pass

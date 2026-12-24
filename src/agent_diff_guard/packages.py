"""Name tables for ADG003: import name -> distribution, other Pythons' standard library, and packages
that certainly exist. Data only; how they are used is in project.py and detectors.py."""

# ruff: noqa: SIM905 - long name lists stay readable and diff well as text
from __future__ import annotations

# Import names whose distribution is named differently, or that a distribution always brings along
# (`starlette` with `fastapi`). Keys are import names; values are normalised distribution names, and
# one ending in '-' matches any distribution starting with it (namespace packages, plugin families).
# `python-x`, `pyx`, `x-python`, `x-py` and `django-x` for an import `x` need no entry (see _affixed), nor do
# names that differ only in separators (`zxingcpp` and zxing-cpp).
IMPORT_TO_DIST: dict[str, tuple[str, ...]] = {
    "AppKit": ("pyobjc-", "pyobjc"),
    "Crypto": ("pycryptodome", "pycrypto"),
    "Cryptodome": ("pycryptodomex",),
    "Foundation": ("pyobjc-", "pyobjc"),
    "MySQLdb": ("mysqlclient",),
    "PIL": ("pillow",),
    "Quartz": ("pyobjc-", "pyobjc"),
    "_pytest": ("pytest", "pytest-"),
    "agents": ("openai-agents",),
    "airflow": ("apache-airflow", "apache-airflow-"),
    "anyio": ("httpx", "starlette", "fastapi"),
    "asgiref": ("django",),
    "attr": ("attrs",),
    "azure": ("azure-",),
    "backports": ("backports-",),
    "botbuilder": ("botbuilder-",),
    "botocore": ("boto3", "aiobotocore"),
    "bs4": ("beautifulsoup4",),
    "bson": ("pymongo",),
    "click": ("flask", "typer"),
    "cv2": ("opencv-python", "opencv-contrib-python", "opencv-python-headless", "opencv-contrib-python-headless"),
    "dateutil": ("pandas", "matplotlib", "botocore", "boto3"),
    "discord": ("discord-py", "py-cord"),
    "django": ("django-", "djangorestframework"),
    "django_filters": ("django-filter",),
    "dns": ("dnspython",),
    "faiss": ("faiss-",),
    "fitz": ("pymupdf",),
    "flask": ("flask-",),
    "gi": ("pygobject",),
    "git": ("gitpython",),
    "google": ("google-", "protobuf", "googleapis-common-protos"),
    "googleapiclient": ("google-api-python-client",),
    "grpc": ("grpcio", "grpcio-"),
    "gridfs": ("pymongo",),
    "httpcore": ("httpx",),
    "hydra": ("hydra-core",),
    "itsdangerous": ("flask",),
    "jaraco": ("jaraco-",),
    "jinja2": ("flask", "sphinx"),
    "kombu": ("celery",),
    "langchain_core": ("langchain", "langchain-", "langgraph"),
    "llama_index": ("llama-index", "llama-index-"),
    "markupsafe": ("jinja2", "flask"),
    "mpl_toolkits": ("matplotlib",),
    "mypy_boto3": ("boto3-stubs", "mypy-boto3-"),
    "numpy": ("pandas", "scipy", "scikit-learn", "matplotlib"),
    "objc": ("pyobjc-", "pyobjc"),
    "opentelemetry": ("opentelemetry-",),
    "paho": ("paho-mqtt",),
    "past": ("future",),
    "pinecone": ("pinecone-client",),
    "pkg_resources": ("setuptools",),
    "pluggy": ("pytest",),
    "psycopg2": ("psycopg2-binary",),
    "pydantic": ("fastapi", "pydantic-"),
    "pydantic_ai": ("pydantic-ai-slim",),
    "pydantic_core": ("pydantic", "fastapi"),
    "pydispatch": ("pydispatcher", "pypydispatcher"),
    "pylab": ("matplotlib",),
    "py": ("pytest",),
    "pytest": ("pytest-",),
    "pytest_docker_tools": ("pytest-celery",),
    "pynvml": ("nvidia-ml-py",),
    "pythoncom": ("pywin32", "pypiwin32"),
    "pythonjsonlogger": ("python-json-logger",),
    "pywintypes": ("pywin32", "pypiwin32"),
    "rest_framework": ("djangorestframework", "djangorestframework-"),
    "ruamel": ("ruamel-yaml",),
    "serpapi": ("google-search-results",),
    "skimage": ("scikit-image",),
    "sklearn": ("scikit-learn",),
    "snowflake": ("snowflake-",),
    "sphinx": ("sphinx-",),
    "sphinxcontrib": ("sphinxcontrib-",),
    "sqlalchemy": ("alembic", "flask-sqlalchemy", "sqlmodel"),
    "starlette": ("fastapi",),
    "telegram": ("python-telegram-bot",),
    "tlz": ("toolz", "cytoolz"),
    "tree_sitter": ("tree-sitter-",),
    "typing_extensions": ("pydantic", "fastapi", "sqlalchemy"),
    "umap": ("umap-learn",),
    "urllib3": ("requests",),
    "weaviate": ("weaviate-client",),
    "websocket": ("websocket-client",),
    "werkzeug": ("flask",),
    **dict.fromkeys(
        """
        win32api win32clipboard win32com win32con win32console win32crypt win32event win32file win32gui win32job
        win32net win32pdh win32pipe win32print win32process win32profile win32security win32service
        win32serviceutil win32ts win32ui winerror
        """.split(),
        ("pywin32", "pypiwin32"),
    ),
    "wx": ("wxpython",),
    "yaml": ("pyyaml",),
    "zope": ("zope-",),
}
# `sys.stdlib_module_names` is the running interpreter's. These are in the standard library of
# another supported Python, so importing them is not a hallucinated package.
OTHER_STDLIB = frozenset(
    """
    annotationlib compression
    aifc asynchat asyncore audioop cgi cgitb chunk crypt distutils imghdr imp lib2to3 mailcap msilib nis nntplib
    ossaudiodev pipes smtpd sndhdr spwd sunau telnetlib uu xdrlib
    """.split()  # first line: added in 3.14; the rest: removed in 3.12 or 3.13
)
# Import names of widely used packages. For these "not declared" cannot mean "does not exist", so the
# finding says so and is milder in tests and in lazy imports. Not a complete list of PyPI: a name that
# is missing here is reported the way an unknown package is.
WELL_KNOWN = frozenset(
    """
    absl accelerate aiobotocore aiofiles aiogram aiohttp aioredis aiosqlite airflow alembic altair anthropic
    anyio AppKit apscheduler apsw arrow asgiref asyncpg attr attrs azure babel backoff bcrypt billiard
    bitsandbytes black bleach blinker bokeh boto3 botocore brotli bs4 cachetools cassandra catboost ccxt celery
    certifi cffi chainlit channels chardet charset_normalizer chromadb click clickhouse_connect
    clickhouse_driver cloudpickle colorama coverage crewai croniter Crypto Cryptodome cryptography cv2 dagster
    dash dask databases datasets dateutil dbt debugpy deepdiff diffusers dill discord django dns docker docutils
    docx dotenv duckdb einops elasticsearch email_validator eventlet exa_py execnet factory faiss faker
    fakeredis fastapi fastmcp feedparser filelock fire firecrawl fitz flask Foundation freezegun fsspec gensim
    gevent git github google googleapiclient gradio graphql great_expectations greenlet grpc gspread gunicorn
    h11 h2 h5py hatchling hpack httpcore httptools httpx huggingface_hub humanize hyperframe hypothesis ibis
    idna imageio importlib_metadata importlib_resources instructor ipykernel IPython ipywidgets isodate
    itemadapter itsdangerous jinja2 jmespath joblib jose jsonpatch jsonschema jupyter_client jupyter_core
    jupyter_server jwt kafka keras kombu langchain langchain_anthropic langchain_community langchain_core
    langchain_openai langgraph langsmith libcst librosa lightgbm lightning litellm litestar llama_index loguru
    lxml mako mangum markdown markupsafe marshmallow matplotlib mcp mlflow mock moto msgpack multidict mypy
    MySQLdb nacl nbformat neo4j networkx nltk notebook nox numba numpy objc ollama onnx onnxruntime openai
    OpenGL openpyxl OpenSSL opentelemetry oracledb orjson packaging pandas pandera paramiko parsel parso passlib
    peewee peft pexpect pika PIL pinecone pip pkg_resources playwright plotly pluggy polars pre_commit prefect
    prometheus_client prompt_toolkit psutil psycopg psycopg2 pyarrow pyasn1 pyaudio pyautogui pycparser pydantic
    pydantic_ai pydantic_core pydantic_settings pydispatch pyftpdlib pygments pymilvus pymongo pymysql pynput
    pyodbc pyparsing pypdf pyperclip pyppeteer pyspark pytesseract pytest pytest_asyncio pytest_mock pythoncom
    pytz pywintypes qdrant_client Quartz ray readability redis referencing regex requests requests_mock respx
    rich ruamel s3fs sanic scipy scrapy seaborn selenium sentence_transformers sentry_sdk serial setuptools
    shapely simplejson six skimage sklearn slack_sdk sniffio snowflake socketio sortedcontainers sounddevice
    soundfile spacy sphinx sqlalchemy sqlglot sqlmodel sqlparse starlette statsmodels strawberry streamlit
    stripe structlog sympy tabulate tavily telegram telethon tenacity tensorboard tensorflow termcolor
    testcontainers tiktoken time_machine tokenizers toml tomli tomli_w tomlkit toolz torch torchaudio
    torchvision tornado tortoise tqdm transformers tree_sitter trio trl trustme twilio twisted typeguard typer
    typing_extensions tzdata tzlocal ujson unidiff unsloth urllib3 uvicorn uvloop vcr virtualenv vk_api vllm
    wandb watchdog watchfiles weaviate websocket websockets werkzeug wheel win32api win32com win32con win32event
    win32file win32gui win32pipe win32process wrapt wsproto xgboost Xlib xlrd xmltodict yaml yarl yfinance zmq
    zope zstandard
    """.split()
)

from __future__ import annotations

import pytest

from agent_diff_guard.diff_parser import DiffParseError, parse_unified_diff

MODIFIED = """\
diff --git a/app/service.py b/app/service.py
index 3b18e51..a9c4f2e 100644
--- a/app/service.py
+++ b/app/service.py
@@ -1,4 +1,5 @@
 import os
+import json

 def run():
-    return 1
+    return 2
@@ -20 +21,2 @@ def tail():
 x = 1
+y = 2
"""


def test_modified_file_maps_added_lines_to_post_image() -> None:
    (diff,) = parse_unified_diff(MODIFIED)
    assert diff.path == "app/service.py"
    assert diff.status == "modified"
    assert diff.old_path is None
    assert [h.added for h in diff.hunks] == [(2, 5), (22,)]
    assert diff.added_lines == frozenset({2, 5, 22})


def test_hunk_header_counts_default_to_one() -> None:
    (diff,) = parse_unified_diff(MODIFIED)
    second = diff.hunks[1]
    assert (second.old_start, second.old_len, second.new_start, second.new_len) == (20, 1, 21, 2)


def test_new_deleted_renamed_and_binary_files() -> None:
    text = """\
diff --git a/new.py b/new.py
new file mode 100644
--- /dev/null
+++ b/new.py
@@ -0,0 +1,2 @@
+a = 1
+b = 2
diff --git a/old.py b/old.py
deleted file mode 100644
--- a/old.py
+++ /dev/null
@@ -1 +0,0 @@
-gone = True
diff --git a/pkg/a.py b/pkg/b.py
similarity index 90%
rename from pkg/a.py
rename to pkg/b.py
--- a/pkg/a.py
+++ b/pkg/b.py
@@ -1 +1 @@
-x = 1
+x = 2
diff --git a/logo.png b/logo.png
Binary files a/logo.png and b/logo.png differ
diff --git a/run.sh b/run.sh
old mode 100644
new mode 100755
"""
    files = {f.path: f for f in parse_unified_diff(text)}
    assert files["new.py"].status == "added"
    assert files["new.py"].added_lines == frozenset({1, 2})
    assert files["old.py"].status == "deleted"
    assert files["old.py"].added_lines == frozenset()
    assert files["pkg/b.py"].status == "renamed"
    assert files["pkg/b.py"].old_path == "pkg/a.py"
    assert files["pkg/b.py"].added_lines == frozenset({1})
    assert files["logo.png"].is_binary
    assert files["run.sh"].hunks == ()


def test_pure_rename_without_hunks() -> None:
    text = """\
diff --git a/a.py b/b.py
similarity index 100%
rename from a.py
rename to b.py
"""
    (diff,) = parse_unified_diff(text)
    assert (diff.path, diff.old_path, diff.status, diff.hunks) == ("b.py", "a.py", "renamed", ())


def test_quoted_paths_with_spaces_and_unicode() -> None:
    text = (
        'diff --git "a/my dir/caf\\303\\251.py" "b/my dir/caf\\303\\251.py"\n'
        "new file mode 100644\n"
        "--- /dev/null\n"
        '+++ "b/my dir/caf\\303\\251.py"\n'
        "@@ -0,0 +1 @@\n"
        "+x = 1\n"
    )
    (diff,) = parse_unified_diff(text)
    assert diff.path == "my dir/café.py"


def test_plain_diff_without_git_headers_and_no_prefix() -> None:
    text = """\
--- service.py\t2024-01-01 10:00:00
+++ service.py\t2024-01-02 10:00:00
@@ -1,2 +1,3 @@
 a = 1
+b = 2
 c = 3
"""
    (diff,) = parse_unified_diff(text)
    assert diff.path == "service.py"
    assert diff.added_lines == frozenset({2})


def test_crlf_no_newline_marker_and_lines_that_look_like_headers() -> None:
    text = (
        "diff --git a/m.py b/m.py\r\n"
        "--- a/m.py\r\n"
        "+++ b/m.py\r\n"
        "@@ -1,2 +1,3 @@\r\n"
        " x = 1\r\n"
        "--- not a header, a removed line\r\n"
        "+++ an added line\r\n"
        "+y = 2\r\n"
        "\\ No newline at end of file\r\n"
    )
    (diff,) = parse_unified_diff(text)
    assert diff.added_lines == frozenset({2, 3})


def test_empty_context_line_counts_as_context() -> None:
    text = "--- a/m.py\n+++ b/m.py\n@@ -1,3 +1,4 @@\n a = 1\n\n+b = 2\n c = 3\n"
    (diff,) = parse_unified_diff(text)
    assert diff.added_lines == frozenset({3})


@pytest.mark.parametrize(
    "text",
    [
        "@@ -1 +1 @@\n+x\n",
        "--- a/m.py\n+++ b/m.py\n@@ -1,2 +1,2 @@\n+only one line\n",
        "--- a/m.py\n+++ b/m.py\n@@ -x +1 @@\n+a\n",
    ],
    ids=["hunk_outside_file", "short_hunk", "bad_header"],
)
def test_malformed_diffs_raise(text: str) -> None:
    with pytest.raises(DiffParseError):
        parse_unified_diff(text)


def test_empty_input() -> None:
    assert parse_unified_diff("") == []

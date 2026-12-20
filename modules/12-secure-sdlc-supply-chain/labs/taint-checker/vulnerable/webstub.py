"""A tiny stand-in for flask.request so the sample app runs with the stdlib only.

The taint checker never imports this file: it only reads app.py's syntax tree.
exploit/confirm_sqli.py uses it to run the sample and prove the SQL injection is real.
"""


class _Args(dict):
    def get(self, key, default=None):
        return super().get(key, default)


class _Request:
    def __init__(self):
        self.args = _Args()
        self.form = _Args()


request = _Request()

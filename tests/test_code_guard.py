"""Static check on run_diagnostic code (security/code_guard.py). Nothing here is executed:
check_code() only parses the code and resolves names against the allowed modules."""
import pytest

from security.code_guard import check_code

LEGIT = [
    "import json, math\nprint(json.dumps({'root': math.sqrt(2)}))",
    "import datetime\nprint(datetime.datetime.now().isoformat())",
    "from datetime import date, timedelta\nprint(date.today() + timedelta(days=7))",
    "import re\nprint(re.findall(r'\\d+', 'odometer 48200 km'))",
    "import statistics\nprint(statistics.mean([34200, 39850]))",
    "import decimal\nprint(decimal.Decimal('640.00') * 2)",
    "readings = [34200, 39850]\nprint(max(readings) - min(readings))",
]

# Each reaches a module the allowlist does not grant, through one it does.
TRAVERSAL = [
    "import re\nprint(re.enum)",
    "import re\nx = re.enum.sys",
    "import json\nprint(json.codecs)",
    "import decimal\nprint(decimal.sys)",
    "import datetime\nprint(datetime.sys)",
    "import re as r\nprint(r.enum)",
    "import json.decoder",
    "from json import codecs",
    "from re import *",
    "import re\nm = re\nprint(m)",
    "import re\nprint(re)",
]
FRAMES = [
    "g = (i for i in [1])\nprint(g.gi_frame)",
    "def f():\n    pass\nprint(f.f_globals)",
]


@pytest.mark.parametrize("code", LEGIT)
def test_ordinary_diagnostics_pass(code):
    assert check_code(code) is None


@pytest.mark.parametrize("code", TRAVERSAL)
def test_reaching_other_modules_is_refused(code):
    assert check_code(code) is not None


@pytest.mark.parametrize("code", FRAMES)
def test_frame_and_globals_attributes_are_refused(code):
    assert check_code(code) is not None

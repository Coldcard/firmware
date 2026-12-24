# (c) Copyright 2026 by Coinkite Inc. This file is covered by license found in COPYING-CC.
from stash import SensitiveValues as SV

# Refresh and refill before the pending check gets a chance to run.
with SV():
    task = SV._cache_task
    assert task is not None

with SV():
    assert SV._cache_task is task

SV.clear_cache()
with SV():
    assert SV._cache_task is task

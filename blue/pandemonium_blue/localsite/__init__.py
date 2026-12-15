"""A live end-to-end test on this PC, outside Docker: a small test shop, local attacks, Blue reacting.

    pandemonium-blue localsite serve      # the shop on http://127.0.0.1:8090
    pandemonium-blue localsite attack     # brute force, SQL injection and probing, from 127.0.0.1
    pandemonium-blue soar watch --source localsite   # the shop's log -> Sigma -> SOAR case
    pandemonium-blue localsite demo       # all three at once, until Ctrl+C
"""

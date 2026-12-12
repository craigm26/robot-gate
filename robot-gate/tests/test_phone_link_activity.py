"""GET /v1/activity through the phone link (robot-gate 0.9.1): the app's "Now and next" panel reads
the goal and the steps of a running sequence. A paired phone's bearer with the read scope, like
/v1/pending; a provisional phone never; no bearer never. Mock gate on 127.0.0.1 only."""

from __future__ import annotations

from phone_link_support import mark_provisional
from test_phone_link import LinkCase

from robot_gate import phone_link as pl

ACTIVITY = "/v1/activity"


class TestActivityThroughTheLink(LinkCase):
    def test_it_is_a_bearer_route(self):
        self.assertIn(("GET", ACTIVITY), pl.BEARER_ROUTES)

    def test_a_paired_phone_reads_it(self):
        _dev, bearer = self.pair()
        doc = {"schema": "robot-gate.activity/0.1", "state": "idle", "steps": []}
        self.gate.answers[ACTIVITY] = (200, doc)
        r = self.req("GET", ACTIVITY, bearer=bearer)
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(r.json(), doc)
        self.assertEqual(self.gate.seen(ACTIVITY), 1)

    def test_no_bearer_and_a_provisional_phone_are_refused(self):
        self.gate.answers[ACTIVITY] = (200, {"state": "idle"})
        self.assertEqual(self.req("GET", ACTIVITY).status, 401)
        dev, bearer = self.pair()
        mark_provisional(self.gate.store.path, dev)
        r = self.req("GET", ACTIVITY, bearer=bearer)
        self.assertEqual(r.status, 403, r.body)
        self.assertEqual(self.gate.seen(ACTIVITY), 0)

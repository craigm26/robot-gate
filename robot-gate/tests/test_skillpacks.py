from __future__ import annotations

import json
from pathlib import Path

from robot_gate.cli import main as cli_main
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.skillpacks import SKILL_PACK_CATALOG, install_skill_pack, list_skill_packs


def test_list_and_filter_vertical_skill_packs() -> None:
    all_packs = list_skill_packs()
    assert len(all_packs) == 4
    cnc = list_skill_packs(robot="ur5e", job="cnc")
    assert len(cnc) == 1 and cnc[0]["pack_id"] == "cnc-tending-haas-vf2"
    humanoid = list_skill_packs(robot="asimov-1")
    assert len(humanoid) == 1 and humanoid[0]["pack_id"] == "warehouse-unpack-and-ship-humanoid"


def test_install_every_skill_pack_passes_full_gate_and_bounded_envelope(tmp_path: Path) -> None:
    for pack_id in SKILL_PACK_CATALOG:
        ws = tmp_path / pack_id
        res = install_skill_pack(pack_id, ws, sign=True)
        assert res["installed"] is True
        assert res["starting_trust_level"] == "L0_OBSERVE"
        assert "envelope-0.2-verified" in res["envelope_check"]
        assert (ws / "ROBOT.md").exists()
        assert (ws / "envelope.json").exists()
        assert (ws / "datums.yaml").exists()
        assert (ws / "skill_pack.yaml").exists()
        assert (ws / ".robot-gate" / "trust_ladder.json").exists()

        # Every installed Skill Pack must immediately pass sim-only pre-flight (Stage 2 NOT_MEASURED until --live)
        cfg = GateConfig.load(ws / "gate.yaml")
        receipt = run_gate_check(ws, cfg, sim_only=True)
        assert receipt.sim_only_passed, f"{pack_id} failed gate: {[s for s in receipt.stages if s.status == 'FAIL']}"
        assert receipt.passed is False
        assert receipt.stage_status("hardware_drift") == "NOT_MEASURED"


def test_cli_packs_list_and_install(tmp_path: Path, capsys) -> None:
    assert cli_main(["packs", "list", "--robot", "so-arm101", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 1 and listed[0]["pack_id"] == "benchtop-kitting-and-qc-soarm101"

    ws = tmp_path / "cnc_cell"
    assert cli_main(["packs", "install", "cnc-tending-haas-vf2", "--dir", str(ws), "--json"]) == 0
    installed = json.loads(capsys.readouterr().out)
    assert installed["pack_id"] == "cnc-tending-haas-vf2"
    assert "kurt_vise_seat" in installed["datums_to_teach"]

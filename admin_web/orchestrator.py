from __future__ import annotations

import os
from typing import Any

import requests

from shared.schedule import assess_next_action, initial_timing_check

from .state import AdminState


class Orchestrator:
    def __init__(
        self,
        auth_url: str | None = None,
        state: AdminState | None = None,
        client_url: str | None = None,
    ) -> None:
        self.auth_url = (auth_url or os.environ.get("AUTH_HTTP_URL", "http://127.0.0.1:8081")).rstrip("/")
        self.client_url = (client_url or os.environ.get("CLIENT_HTTP_URL", "")).rstrip("/")
        self.state = state or AdminState()
        self.session = requests.Session()

    def get_auth_state(self) -> dict[str, Any]:
        response = self.session.get(f"{self.auth_url}/state", timeout=3.0)
        response.raise_for_status()
        return response.json()

    def check_plan(self, params: dict[str, Any]) -> dict[str, Any]:
        response = self.session.post(f"{self.auth_url}/plan/check", json=params, timeout=3.0)
        data = response.json()
        if response.status_code >= 400:
            data.setdefault("feasible", False)
        return data

    def check_stop_plan(self, params: dict[str, Any]) -> dict[str, Any]:
        response = self.session.post(
            f"{self.auth_url}/stopsign/check", json=params, timeout=5.0
        )
        data = response.json()
        if response.status_code >= 400:
            data.setdefault("feasible", False)
        return data

    def _post(self, path: str, payload: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None, bool]:
        try:
            response = self.session.post(f"{self.auth_url}{path}", json=payload, timeout=4.0)
            try:
                data = response.json()
            except ValueError:
                data = {"http_status": response.status_code, "text": response.text[:500]}
            if response.status_code >= 400:
                return data, str(data.get("error") or f"HTTP {response.status_code}"), False
            return data, None, False
        except requests.RequestException as exc:
            # The commit may or may not have happened; reconciliation is authoritative.
            return None, f"回执/传输丢失：{type(exc).__name__}: {exc}", True

    def submit_rollover(self, params: dict[str, Any]) -> dict[str, Any]:
        try:
            auth_before = self.get_auth_state()
        except Exception as exc:
            return {"ok": False, "error": f"无法连接权威端：{type(exc).__name__}: {exc}", "view": self.view()}
        stop = auth_before.get("stop") or {}
        if stop.get("active"):
            message = "停签窗口正在生效；窗口结束前不做在线签名，也不能开始换钥或重置。原区保持照旧。"
            self.state.event("rollover_blocked_by_stopsign", message)
            return {"ok": False, "error": message, "view": self.view()}

        evaluation = self.check_plan(params)
        if not evaluation.get("feasible"):
            errors = evaluation.get("errors") or [evaluation.get("error", "参数不可行")]
            self.state.event("initial_no_solution", "；".join(errors), evaluation=evaluation)
            return {"ok": False, "evaluation": evaluation, "view": self.view()}

        clean = {
            "dnskey_ttl": int(evaluation["dnskey_ttl"]),
            "a_ttl": int(evaluation["a_ttl"]),
            "udp_cap": int(evaluation["udp_cap"]),
            "retire_seconds": int(evaluation["retire_seconds"]),
        }
        # A new drill starts from a clean original phase and clean demo client
        # cache. This prevents a pre-form query cached under factory TTLs from
        # being mistaken for a TTL used by the rollover schedule. The fixed KSK
        # remains fixed; only the demo ZSKs/phase are reset.
        # (A stop window would also be cleared by this reset; it is guarded by
        # the auth-side 409 and translated to an error below.)
        try:
            self.reset_demo()
        except Exception as exc:
            return {"ok": False, "error": f"开始前重置失败：{type(exc).__name__}: {exc}", "view": self.view()}
        with self.state.lock:
            self.state.data["pending_start"] = clean
            self.state.data["last_error"] = None
            self.state.save()
        self.state.event("plan_accepted", "参数和报文限额可行，已保存待发布计划", plan=clean)
        result = self.reconcile()
        result["evaluation"] = evaluation
        return result

    def reconcile(self, auto_publish: bool = True) -> dict[str, Any]:
        try:
            auth = self.get_auth_state()
        except Exception as exc:
            message = f"无法连接权威端：{type(exc).__name__}: {exc}"
            with self.state.lock:
                self.state.data["last_error"] = message
                self.state.save()
            return {"ok": False, "error": message, "view": self.view()}

        with self.state.lock:
            self.state.data["last_auth"] = auth
            auth_plan = auth.get("plan")
            if auth_plan:
                self.state.data["adopted_plan"] = auth_plan
                self.state.data["pending_start"] = None
            stop = auth.get("stop")
            if stop is not None:
                self.state.data["stop_active"] = stop.get("active", False)
            self.state.data["last_error"] = None
            self.state.save()

        # A feasible plan accepted by the UI may not have reached / completed
        # the first authority call before an abort or injected failure.
        pending = self.state.snapshot().get("pending_start")
        if not auth.get("plan") and pending:
            timing = initial_timing_check(
                int(auth["now"]),
                int(pending["dnskey_ttl"]),
                int(pending["a_ttl"]),
                int(pending["retire_seconds"]),
            )
            if not timing["feasible"]:
                with self.state.lock:
                    self.state.data["assessment"] = timing
                    self.state.data["hold"] = timing["reason"]
                    self.state.data["last_error"] = timing["reason"]
                    self.state.save()
                self.state.event("hold_original", timing["reason"])
                return {"ok": False, "held": True, "reason": timing["reason"], "view": self.view()}

            if auto_publish:
                data, error, uncertain = self._post("/rollover/start", pending)
                if error:
                    self.state.event(
                        "start_failed_or_unknown",
                        error,
                        uncertain_receipt=uncertain,
                        response=data,
                    )
                    if not uncertain:
                        with self.state.lock:
                            self.state.data["last_error"] = error
                            self.state.save()
                else:
                    self.state.event("phase_effective", "prepublished 已由权威端确认", response=data)
                try:
                    auth = self.get_auth_state()
                    with self.state.lock:
                        self.state.data["last_auth"] = auth
                        if auth.get("plan"):
                            self.state.data["adopted_plan"] = auth["plan"]
                            self.state.data["pending_start"] = None
                        self.state.save()
                except Exception:
                    pass

        assessment: dict[str, Any] | None = None
        plan = auth.get("plan")
        if plan:
            assessment = assess_next_action(
                auth["phase"],
                int(auth["now"]),
                auth.get("first_effective") or {},
                plan,
            )
            with self.state.lock:
                self.state.data["assessment"] = assessment
                if assessment.get("hold_reason"):
                    self.state.data["hold"] = assessment["hold_reason"]
                elif assessment.get("action") == "complete":
                    self.state.data["hold"] = None
                self.state.save()

            if auto_publish and assessment.get("may_publish"):
                target = assessment["publish_phase"]
                payload = {"phase": target, "request_id": f"{os.getpid()}-{auth['now']}-{target}"}
                data, error, uncertain = self._post("/publish", payload)
                if error:
                    self.state.event(
                        "publish_failed_or_unknown",
                        error,
                        target=target,
                        uncertain_receipt=uncertain,
                        response=data,
                    )
                else:
                    self.state.event(
                        "phase_confirmed",
                        f"{target} 已由权威端确认",
                        target=target,
                        duplicate=bool(data.get("duplicate")) if data else False,
                    )

                # Re-read the authority, which is the source of truth for the
                # actual phase and first-effective drill timestamp.
                try:
                    auth = self.get_auth_state()
                    with self.state.lock:
                        self.state.data["last_auth"] = auth
                        if auth.get("plan"):
                            self.state.data["adopted_plan"] = auth["plan"]
                        self.state.save()
                    plan = auth.get("plan")
                    if plan:
                        assessment = assess_next_action(
                            auth["phase"],
                            int(auth["now"]),
                            auth.get("first_effective") or {},
                            plan,
                        )
                        with self.state.lock:
                            self.state.data["assessment"] = assessment
                            if assessment.get("hold_reason"):
                                self.state.data["hold"] = assessment["hold_reason"]
                            self.state.save()
                except Exception as exc:
                    self.state.event("reconcile_read_failed", str(exc))

        return {"ok": True, "auth": auth, "assessment": assessment, "view": self.view()}

    def submit_stopsign(self, params: dict[str, Any]) -> dict[str, Any]:
        evaluation = self.check_stop_plan(params)
        if not evaluation.get("feasible"):
            errors = evaluation.get("errors") or [evaluation.get("error", "停签预算不可行")]
            self.state.event("stopsign_no_solution", "；".join(errors), evaluation=evaluation)
            return {"ok": False, "evaluation": evaluation, "view": self.view()}

        payload = {
            "stop_seconds": int(evaluation["stop_seconds"]),
            "max_sig_lifetime": int(evaluation["max_sig_lifetime"]),
            "presigned_limit": int(evaluation["presigned_limit"]),
            "min_cache_ttl": int(evaluation["min_cache_ttl"]),
        }
        data, error, _uncertain = self._post("/stopsign/start", payload)
        if error:
            self.state.event("stopsign_start_failed", error, response=data)
            with self.state.lock:
                self.state.data["last_error"] = error
                self.state.save()
            return {
                "ok": False,
                "error": error,
                "evaluation": evaluation,
                "response": data,
                "view": self.view(),
            }
        self.state.event(
            "stopsign_started",
            (
                f"停签窗口 {evaluation['stop_seconds']}s 开始；"
                f"{evaluation['copies_required']} 份预签，每份可用 {evaluation['step']}s"
            ),
            plan=payload,
            copies=evaluation.get("copies_required"),
        )
        result = self.reconcile()
        result["evaluation"] = evaluation
        result["stop"] = data.get("stop") if isinstance(data, dict) else None
        return result

    def submit_stopsign_end(self) -> dict[str, Any]:
        data, error, _uncertain = self._post("/stopsign/end", {})
        if error:
            self.state.event("stopsign_end_failed", error, response=data)
            return {"ok": False, "error": error, "response": data, "view": self.view()}
        self.state.event("stopsign_ended", "停签窗口结束，权威端恢复在线签名")
        result = self.reconcile()
        result["stop"] = None
        return result

    def advance_clock(self, seconds: int) -> dict[str, Any]:
        seconds = int(seconds)
        response = self.session.post(
            f"{self.auth_url}/clock/advance", json={"seconds": seconds}, timeout=3.0
        )
        response.raise_for_status()
        self.state.event("clock_advanced", f"演练时钟推进 {seconds}s", seconds=seconds)
        return self.reconcile()

    def set_fault(self, mode: str, phase: str | None = None) -> dict[str, Any]:
        response = self.session.post(
            f"{self.auth_url}/fault", json={"mode": mode, "phase": phase}, timeout=3.0
        )
        response.raise_for_status()
        with self.state.lock:
            self.state.data["fault_selection"] = {"mode": mode, "phase": phase}
            self.state.save()
        self.state.event("fault_set", f"故障模式={mode}, phase={phase}")
        return response.json()

    def reset_demo(self) -> dict[str, Any]:
        response = self.session.post(f"{self.auth_url}/reset", json={}, timeout=3.0)
        if response.status_code == 409:
            data = response.json() if response.content else {}
            raise RuntimeError(data.get("error") or "权威端拒绝重置（停签窗口生效中）")
        response.raise_for_status()
        with self.state.lock:
            keep_started = self.state.data.get("started_real")
            self.state.data = {
                "pending_start": None,
                "adopted_plan": None,
                "last_auth": response.json().get("state"),
                "assessment": None,
                "hold": None,
                "last_error": None,
                "ledger": [{"real_time": __import__("time").time(), "kind": "reset", "message": "管理端已重置"}],
                "fault_selection": {"mode": "none", "phase": None},
                "started_real": keep_started,
            }
            self.state.save()
        if self.client_url:
            try:
                self.session.post(f"{self.client_url}/api/cache/clear", json={}, timeout=2.0)
            except requests.RequestException:
                pass
        return response.json()

    def probe_client(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.client_url:
            return {"ok": False, "error": "未配置 CLIENT_HTTP_URL"}
        response = self.session.post(f"{self.client_url}/api/probe", json=payload, timeout=5.0)
        return response.json()

    def view(self) -> dict[str, Any]:
        data = self.state.snapshot()
        return data


import unittest

from diagnostic_engine.engine import (
    DiagnosticFSM,
    DiagnosticState,
    generate_diagnostic_report
)


class TestDiagnosticFSM(unittest.TestCase):

    def setUp(self):
        self.metrics = {
            "gateway_reachable": True,
            "internet_reachable": True,
            "dns_success": True,
            "packet_loss_percent": 0.0,
            "rtt_ms": 25,
            "path_mtu": 1500,
            "expected_mtu": 1500,
            "dns_response_time_ms": 15,
            "dns_resolver_results": {
                "8.8.8.8": True,
                "1.1.1.1": True,
                "9.9.9.9": True
            }
        }

    def test_initial_state(self):
        """Verify that the FSM starts in the IDLE state."""

        fsm = DiagnosticFSM()

        self.assertEqual(
            fsm.state,
            DiagnosticState.IDLE
        )

        self.assertEqual(fsm.history, ["IDLE"])

    def test_successful_execution(self):
        """Verify successful completion of a diagnostic request."""

        fsm = DiagnosticFSM()

        report = fsm.run(self.metrics)

        self.assertEqual(
            fsm.state,
            DiagnosticState.COMPLETED
        )

        self.assertEqual(
            report["status"],
            "COMPLETED"
        )

        self.assertEqual(
            report["root_cause"],
            "NO_ISSUE_DETECTED"
        )

    def test_state_history(self):
        """Verify the correct order of state transitions."""

        fsm = DiagnosticFSM()

        fsm.run(self.metrics)

        expected_history = [
            "IDLE",
            "VALIDATING_METRICS",
            "EVALUATING_RULES",
            "IDENTIFYING_ROOT_CAUSE",
            "GENERATING_REPORT",
            "COMPLETED"
        ]

        self.assertEqual(
            fsm.history,
            expected_history
        )

    def test_invalid_transition(self):
        """Reject transitions that are not allowed."""

        fsm = DiagnosticFSM()

        with self.assertRaises(ValueError):
            fsm.transition(
                DiagnosticState.COMPLETED
            )

        self.assertEqual(
            fsm.state,
            DiagnosticState.IDLE
        )

        self.assertEqual(fsm.history, ["IDLE"])

    def test_error_state(self):
        """Verify transition to ERROR when metrics are invalid."""

        fsm = DiagnosticFSM()

        invalid_metrics = self.metrics.copy()
        invalid_metrics["packet_loss_percent"] = 150

        with self.assertRaises(ValueError):
            fsm.run(invalid_metrics)

        self.assertEqual(
            fsm.state,
            DiagnosticState.ERROR
        )

        self.assertEqual(
            fsm.history,
            [
                "IDLE",
                "VALIDATING_METRICS",
                "ERROR"
            ]
        )

    def test_independent_fsm_instances(self):
        """Verify that diagnostic sessions have independent states."""

        first_fsm = DiagnosticFSM()
        second_fsm = DiagnosticFSM()

        first_fsm.run(self.metrics)

        self.assertEqual(
            first_fsm.state,
            DiagnosticState.COMPLETED
        )

        self.assertEqual(
            second_fsm.state,
            DiagnosticState.IDLE
        )

        self.assertEqual(
            second_fsm.history,
            ["IDLE"]
        )

        report = generate_diagnostic_report(self.metrics)

        self.assertEqual(
            report["status"],
            "COMPLETED"
        )


if __name__ == "__main__":
    unittest.main()

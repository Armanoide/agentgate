import StatusDashboard from "../../status/components/StatusDashboard";
import type { Transport } from "../../queue/stores/queue";

interface Props {
  transport: Transport;
}

export default function BackendSection({ transport }: Props) {
  return (
    <div className="settings-grid">
      <h3 className="settings-subheading">Backend</h3>

      <div className="inspector">
        <div className="inspector-row">
          <span>API</span>
          <code>/api/console</code>
        </div>
        <div className="inspector-row">
          <span>Build</span>
          <code>{__BUILD_COMMIT__}</code>
        </div>
        <div className="inspector-row">
          <span>Transport</span>
          <code>{transport.toUpperCase()}</code>
        </div>
        <p className="hint">read-only — not editable</p>
      </div>

      <StatusDashboard />
    </div>
  );
}

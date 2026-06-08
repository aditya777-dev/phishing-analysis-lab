import { useState } from 'react';
import api from '../api';

export default function ReportPanel({ submissionId }: { submissionId: number }) {
  const [status, setStatus] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  async function trigger() {
    setLoading(true);
    await api.post(`/report/${submissionId}`);
    // Poll until ready
    for (let i = 0; i < 15; i++) {
      await new Promise(r => setTimeout(r, 2000));
      const res = await api.get(`/report/${submissionId}`);
      if (res.data.stix_path) { setStatus(res.data); setLoading(false); return; }
    }
    setLoading(false);
  }

  return (
    <div className="mt-6 bg-gray-800 rounded p-4">
      <h3 className="font-semibold mb-3 text-gray-300">IOC Report</h3>
      {!status && (
        <button onClick={trigger} disabled={loading}
          className="bg-green-700 hover:bg-green-800 text-white px-4 py-2 rounded disabled:opacity-50 text-sm">
          {loading ? 'Generating...' : 'Generate Report'}
        </button>
      )}
      {status && (
        <div className="text-sm space-y-1">
          <p>IOCs collected: <strong>{status.ioc_count}</strong></p>
          <p><a href={`http://localhost:9000/${status.html_path}`} target="_blank"
               rel="noreferrer" className="text-blue-400 hover:underline">HTML Report</a></p>
          <p><a href={`http://localhost:9000/${status.pdf_path}`} target="_blank"
               rel="noreferrer" className="text-blue-400 hover:underline">PDF Report</a></p>
          <p><a href={`http://localhost:9000/${status.stix_path}`} target="_blank"
               rel="noreferrer" className="text-blue-400 hover:underline">STIX Bundle (JSON)</a></p>
        </div>
      )}
    </div>
  );
}

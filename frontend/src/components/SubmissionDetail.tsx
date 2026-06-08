import { useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import api from '../api';
import FlagBadge from './FlagBadge';
import ReportPanel from './ReportPanel';

export default function SubmissionDetail() {
  const { id } = useParams();
  const [data, setData] = useState<any>(null);

  useEffect(() => {
    api.get(`/submission/${id}`).then(r => setData(r.data));
  }, [id]);

  if (!data) return <p className="p-6 text-gray-400">Loading...</p>;

  return (
    <div className="p-6 max-w-4xl">
      <h2 className="text-xl font-bold mb-2">Submission #{id}</h2>
      <div className="mb-4">{data.flags?.map((f: string) => <FlagBadge key={f} flag={f} />)}</div>

      <h3 className="font-semibold mb-2 text-gray-300">URLs</h3>
      {data.urls?.length === 0 && <p className="text-gray-500 text-sm">No URLs extracted.</p>}
      {data.urls?.map((u: any, i: number) => (
        <div key={i} className="bg-gray-800 rounded p-3 mb-3 text-sm font-mono">
          <p className="break-all mb-1">
            <span className={u.flagged ? 'text-red-400' : 'text-green-400'}>
              {u.flagged ? '⚠ ' : '✓ '}
            </span>
            {u.url}
          </p>
          {u.final_url && u.final_url !== u.url &&
            <p className="text-gray-400">→ {u.final_url}</p>}
          <div className="text-gray-400 mt-1 space-x-4">
            {u.vt_positives != null && <span>VT: {u.vt_positives} hits</span>}
            {u.whois_age_days != null && <span>Domain age: {u.whois_age_days}d</span>}
            {u.ip_addresses?.length > 0 && <span>IPs: {u.ip_addresses.join(', ')}</span>}
          </div>
          {u.redirect_chain?.length > 1 && (
            <details className="mt-1 text-gray-500">
              <summary>Redirect chain ({u.redirect_chain.length} hops)</summary>
              <ol className="list-decimal ml-4 mt-1">
                {u.redirect_chain.map((h: string, j: number) => <li key={j}>{h}</li>)}
              </ol>
            </details>
          )}
          {u.screenshot && (
            <img src={`http://localhost:9000/${u.screenshot}`}
                 alt="screenshot" className="mt-2 max-h-40 rounded border border-gray-600" />
          )}
        </div>
      ))}

      <ReportPanel submissionId={Number(id)} />
    </div>
  );
}

import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import api from '../api';
import FlagBadge from './FlagBadge';

export default function SubmissionList() {
  const [ids, setIds]       = useState<number[]>([]);
  const [data, setData]     = useState<Record<number,any>>({});

  useEffect(() => {
    async function load() {
      try {
        const res = await api.get('/submissions');
        const rows: any[] = res.data;
        setIds(rows.map((r: any) => r.submission_id));
        const map: Record<number, any> = {};
        rows.forEach((r: any) => { map[r.submission_id] = r; });
        setData(map);
      } catch {
        // fallback: probe IDs 1–100, skipping gaps
        const found: number[] = [];
        for (let i = 1; i <= 100; i++) {
          try {
            const res = await api.get(`/submission/${i}`);
            found.push(i);
            setData(prev => ({ ...prev, [i]: res.data }));
          } catch { continue; }
        }
        setIds(found);
      }
    }
    load();
  }, []);

  if (ids.length === 0)
    return <p className="p-6 text-gray-400">No submissions yet. Upload an .eml file to get started.</p>;

  return (
    <div className="p-6">
      <h2 className="text-xl font-bold mb-4">Submissions</h2>
      <table className="w-full text-sm border-collapse">
        <thead>
          <tr className="bg-gray-700 text-gray-300">
            <th className="p-2 text-left">ID</th>
            <th className="p-2 text-left">Flags</th>
            <th className="p-2 text-left">Flagged URLs</th>
            <th className="p-2 text-left">Actions</th>
          </tr>
        </thead>
        <tbody>
          {ids.map(id => {
            const d = data[id];
            const flaggedUrls = d?.urls?.filter((u: any) => u.flagged).length ?? 0;
            return (
              <tr key={id} className="border-t border-gray-700 hover:bg-gray-800">
                <td className="p-2">{id}</td>
                <td className="p-2">{d?.flags?.map((f: string) => <FlagBadge key={f} flag={f} />)}</td>
                <td className="p-2">{flaggedUrls}</td>
                <td className="p-2">
                  <Link to={`/submission/${id}`} className="text-blue-400 hover:underline mr-3">Detail</Link>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

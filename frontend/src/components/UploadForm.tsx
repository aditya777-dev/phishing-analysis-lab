import { useState } from 'react';
import api from '../api';
import FlagBadge from './FlagBadge';

export default function UploadForm() {
  const [file, setFile]     = useState<File | null>(null);
  const [result, setResult] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError]   = useState('');

  async function handleSubmit() {
    if (!file) return;
    setLoading(true); setError(''); setResult(null);
    const form = new FormData();
    form.append('file', file);
    try {
      const res = await api.post('/upload', form, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      setResult(res.data);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="p-6 max-w-xl">
      <h2 className="text-xl font-bold mb-4">Submit Phishing Email</h2>
      <input
        type="file" accept=".eml"
        onChange={e => setFile(e.target.files?.[0] ?? null)}
        className="block mb-3 text-sm"
      />
      <button
        onClick={handleSubmit} disabled={!file || loading}
        className="bg-blue-600 hover:bg-blue-700 text-white px-4 py-2 rounded disabled:opacity-50"
      >
        {loading ? 'Uploading...' : 'Upload .eml'}
      </button>

      {error && <p className="text-red-400 mt-3">{error}</p>}

      {result && (
        <div className="mt-4 bg-gray-800 rounded p-4 text-sm">
          <p className="mb-2">Submission ID: <strong>{result.submission_id}</strong></p>
          <p className="mb-2">URLs queued: {result.urls_queued ?? 0} &nbsp;|&nbsp; Attachments queued: {result.attachments_queued ?? 0}</p>
          <div>{result.heuristic_flags?.map((f: string) => <FlagBadge key={f} flag={f} />)}</div>
        </div>
      )}
    </div>
  );
}

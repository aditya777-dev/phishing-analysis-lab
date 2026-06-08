import { BrowserRouter, Routes, Route, Link } from 'react-router-dom';
import SubmissionList   from './components/SubmissionList';
import SubmissionDetail from './components/SubmissionDetail';
import UploadForm       from './components/UploadForm';

export default function App() {
  return (
    <BrowserRouter>
      <div className="min-h-screen bg-gray-900 text-gray-100">
        <nav className="bg-gray-800 px-6 py-3 flex gap-6 text-sm font-medium">
          <Link to="/"       className="hover:text-blue-400">Submissions</Link>
          <Link to="/upload" className="hover:text-blue-400">Upload</Link>
        </nav>
        <Routes>
          <Route path="/"                element={<SubmissionList />} />
          <Route path="/upload"          element={<UploadForm />} />
          <Route path="/submission/:id"  element={<SubmissionDetail />} />
        </Routes>
      </div>
    </BrowserRouter>
  );
}

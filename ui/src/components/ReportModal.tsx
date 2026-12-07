/*
ui/src/components/ReportModal.tsx
Interactive modal dialog rendering structured remediation report and raw markdown.
*/

import React, { lazy, Suspense, useEffect, useRef, useState } from 'react';
import { ErrorBoundary } from './ErrorBoundary';
import { IconCheck, IconCopy, IconFileText } from './Icons';

const ReportMarkdown = lazy(() => import('./ReportMarkdown'));

interface ReportModalProps {
  runId: string;
  markdown: string;
  loading?: boolean;
  error?: boolean;
  onRetry?: () => void;
  onClose: () => void;
}

export const ReportModal: React.FC<ReportModalProps> = ({
  runId,
  markdown,
  loading = false,
  error = false,
  onRetry,
  onClose,
}) => {
  const [activeTab, setActiveTab] = useState<'rendered' | 'raw'>('rendered');
  const [copied, setCopied] = useState<boolean>(false);
  const [copyError, setCopyError] = useState(false);
  const dialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    dialog?.showModal();
    return () => dialog?.close();
  }, []);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(markdown);
      setCopied(true);
      setCopyError(false);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopyError(true);
    }
  };

  const handleDownload = () => {
    const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `report_${runId}.md`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <dialog ref={dialogRef} className="report-dialog" aria-labelledby="report-dialog-title" onCancel={(event) => {
      event.preventDefault();
      onClose();
    }}>
      <div className="panel-body border-b border-[var(--line)] flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <span className="stat-icon"><IconFileText className="size-[18px]" /></span>
          <div>
            <h2 id="report-dialog-title" className="panel-title">Remediation report</h2>
            <p className="panel-caption font-mono">{runId}</p>
          </div>
        </div>
        <button type="button" onClick={onClose} className="dashboard-button icon-button" aria-label="Close report">✕</button>
      </div>

      <div className="px-4 sm:px-6 py-2.5 border-b border-[var(--line)] flex flex-wrap items-center justify-between gap-2">
        <div className="table-filters" aria-label="Report display">
          <button type="button" className="table-filter" aria-pressed={activeTab === 'rendered'} onClick={() => setActiveTab('rendered')}>Preview</button>
          <button type="button" className="table-filter" aria-pressed={activeTab === 'raw'} onClick={() => setActiveTab('raw')}>Markdown</button>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" onClick={() => void handleCopy()} className="dashboard-button" disabled={loading || !markdown}>
            {copied ? <IconCheck className="size-4" /> : <IconCopy className="size-4" />} {copied ? 'Copied' : 'Copy'}
          </button>
          <button type="button" onClick={handleDownload} className="dashboard-button" disabled={loading || !markdown}>Download</button>
        </div>
        {copyError && <p role="alert" className="panel-caption">Could not copy the report.</p>}
      </div>

      <div className="overflow-y-auto p-4 sm:p-6 text-sm">
        {loading ? (
          <div role="status" aria-live="polite" className="mx-auto max-w-3xl py-2">
            <span className="sr-only">Loading remediation report…</span>
            <div className="animate-pulse space-y-6" aria-hidden="true">
              <div className="space-y-3">
                <div className="h-8 w-2/5 rounded-lg bg-violet-100" />
                <div className="h-4 w-3/5 rounded bg-slate-100" />
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                {[0, 1, 2].map((item) => <div key={item} className="h-24 rounded-xl bg-slate-100" />)}
              </div>
              <div className="space-y-3">
                <div className="h-6 w-1/3 rounded bg-violet-100" />
                <div className="h-4 w-full rounded bg-slate-100" />
                <div className="h-4 w-11/12 rounded bg-slate-100" />
                <div className="h-4 w-4/5 rounded bg-slate-100" />
              </div>
              <div className="h-36 rounded-xl bg-slate-100" />
            </div>
          </div>
        ) : error ? (
          <div className="empty-state" role="alert">
            <h3 className="panel-title">Could not load this report</h3>
            <p className="panel-caption">Check the connection and try again.</p>
            {onRetry && <button type="button" className="dashboard-button mt-4" onClick={onRetry}>Try again</button>}
          </div>
        ) : activeTab === 'rendered' ? (
          <div className="report-markdown max-w-3xl mx-auto">
            {markdown.trim() ? (
              <ErrorBoundary
                fallback={() => (
                  <div className="space-y-3">
                    <div className="dashboard-notice flex flex-wrap items-center justify-between gap-2">
                      <span>Could not load formatted preview (reload the page if a new UI build was deployed). Showing raw markdown.</span>
                      <button type="button" className="dashboard-button text-xs min-h-[30px] py-1 px-2.5" onClick={() => window.location.reload()}>
                        Reload page
                      </button>
                    </div>
                    <pre className="bg-slate-900 text-slate-100 p-4 rounded-xl font-mono text-xs overflow-x-auto leading-relaxed">
                      {markdown}
                    </pre>
                  </div>
                )}
              >
                <Suspense fallback={<p role="status" className="empty-state panel-caption">Loading report preview…</p>}>
                  <ReportMarkdown markdown={markdown} />
                </Suspense>
              </ErrorBoundary>
            ) : <p className="empty-state panel-caption">No report content available for run {runId}.</p>}
          </div>
        ) : (
          <pre className="bg-slate-900 text-slate-100 p-4 rounded-xl font-mono text-xs overflow-x-auto leading-relaxed">
            {markdown || '# No report available'}
          </pre>
        )}
      </div>
    </dialog>
  );
};

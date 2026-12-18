/*
ui/src/components/CopilotDrawer.tsx
Global "Ask VulnFlow" slide-over copilot drawer grounded in active run or workspace context.
*/

import { useEffect, useState } from 'react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { askWorkspaceCopilot, type WorkspaceCopilotResponse } from '../api/client';

interface CopilotMessage {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  status?: WorkspaceCopilotResponse['status'];
  meta?: {
    provider?: string;
    model?: string;
    tokens?: number;
    costUsd?: number;
    citations?: string[];
  };
}

interface CopilotDrawerProps {
  open: boolean;
  onClose: () => void;
  runId: string | null;
  activeTab: string;
}

const RUN_PROMPTS = [
  'Which packages actually reach production code in this run?',
  'What could break if we approve the major upgrades?',
  'Summarize pending approvals and recommended merge order.',
];

const WORKSPACE_PROMPTS = [
  'Which pending approvals are highest priority right now?',
  'Summarize recent remediation runs and any blocked runs.',
  'What is our verified fix rate and estimated engineering savings?',
];

export function CopilotDrawer({ open, onClose, runId, activeTab }: CopilotDrawerProps) {
  const [question, setQuestion] = useState('');
  const [loading, setLoading] = useState(false);
  const [messages, setMessages] = useState<CopilotMessage[]>([]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  const submitQuestion = async (rawText: string) => {
    const trimmed = rawText.trim();
    if (!trimmed || loading) return;

    const userMsg: CopilotMessage = {
      id: `user-${Date.now()}`,
      role: 'user',
      text: trimmed,
    };
    setMessages((prev) => [...prev, userMsg]);
    setQuestion('');
    setLoading(true);

    try {
      const resp = await askWorkspaceCopilot(trimmed, { runId });
      if (resp.status === 'ok' && resp.answer) {
        setMessages((prev) => [
          ...prev,
          {
            id: `assistant-${Date.now()}`,
            role: 'assistant',
            text: resp.answer || '',
            status: 'ok',
            meta: {
              provider: resp.provider,
              model: resp.model,
              tokens: resp.usage?.total_tokens,
              costUsd: resp.usage?.cost_usd,
              citations: resp.citations,
            },
          },
        ]);
      } else {
        setMessages((prev) => [
          ...prev,
          {
            id: `assistant-${Date.now()}`,
            role: 'assistant',
            text: resp.error || 'Copilot could not answer that question.',
            status: resp.status,
          },
        ]);
      }
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        {
          id: `assistant-${Date.now()}`,
          role: 'assistant',
          text: err instanceof Error ? err.message : 'Failed to reach Ask VulnFlow endpoint.',
          status: 'error',
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  if (!open) return null;

  const suggestions = runId ? RUN_PROMPTS : WORKSPACE_PROMPTS;
  const scopeLabel = runId ? `Scoped to ${runId}` : `Workspace (${activeTab})`;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/35 backdrop-blur-[1px]"
      role="dialog"
      aria-modal="true"
      aria-label="Ask VulnFlow Copilot"
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <aside className="flex h-full w-full max-w-lg flex-col border-l border-[var(--line)] bg-[var(--surface)] shadow-2xl">
        <header className="flex items-center justify-between border-b border-[var(--line)] px-5 py-4">
          <div>
            <div className="flex items-center gap-2">
              <span className="inline-flex h-2.5 w-2.5 rounded-full bg-emerald-500" />
              <h2 className="text-base font-semibold text-[var(--ink)]">Ask VulnFlow Copilot</h2>
            </div>
            <p className="mt-0.5 text-xs text-[var(--muted)]">
              Grounded in {scopeLabel} · Advisories, call sites &amp; policy state
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Ask VulnFlow drawer"
            className="rounded-lg border border-[var(--line)] px-2.5 py-1 text-xs font-medium text-[var(--muted)] hover:bg-slate-50 hover:text-[var(--ink)]"
          >
            Close
          </button>
        </header>

        <div className="flex-1 space-y-3 overflow-y-auto px-5 py-4">
          {messages.length === 0 && (
            <div className="rounded-xl border border-[var(--line)] bg-slate-50/70 p-4">
              <p className="text-xs font-semibold uppercase tracking-wide text-[var(--muted)]">
                Suggested Questions
              </p>
              <div className="mt-2.5 flex flex-col gap-2">
                {suggestions.map((prompt) => (
                  <button
                    key={prompt}
                    type="button"
                    onClick={() => void submitQuestion(prompt)}
                    className="rounded-lg border border-[var(--line)] bg-white px-3 py-2 text-left text-xs font-medium text-[var(--ink)] transition hover:border-[var(--accent)] hover:bg-[var(--accent-wash)]/40"
                  >
                    {prompt}
                  </button>
                ))}
              </div>
            </div>
          )}

          {messages.map((msg) => (
            <div
              key={msg.id}
              className={
                msg.role === 'user'
                  ? 'ml-8 rounded-xl bg-[var(--accent)] px-3.5 py-2.5 text-xs text-white'
                  : msg.status && msg.status !== 'ok'
                    ? 'mr-4 rounded-xl border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900'
                    : 'mr-4 rounded-xl border border-[var(--line)] bg-slate-50/80 px-3.5 py-2.5 text-xs text-[var(--ink)]'
              }
            >
              {msg.role === 'user' ? (
                <p className="whitespace-pre-wrap leading-relaxed">{msg.text}</p>
              ) : (
                <div className="prose prose-xs max-w-none leading-relaxed text-[var(--ink)]">
                  <ReactMarkdown remarkPlugins={[remarkGfm]}>{msg.text}</ReactMarkdown>
                </div>
              )}

              {msg.meta && (
                <div className="mt-2 flex flex-wrap items-center gap-2 border-t border-slate-200/70 pt-1.5 text-[11px] text-[var(--muted)]">
                  {msg.meta.provider && (
                    <span>
                      {msg.meta.provider}/{msg.meta.model}
                    </span>
                  )}
                  {typeof msg.meta.tokens === 'number' && msg.meta.tokens > 0 && (
                    <span>· {msg.meta.tokens} tokens</span>
                  )}
                  {typeof msg.meta.costUsd === 'number' && msg.meta.costUsd > 0 && (
                    <span>(${msg.meta.costUsd.toFixed(4)})</span>
                  )}
                  {msg.meta.citations && msg.meta.citations.length > 0 && (
                    <span>· Citations: {msg.meta.citations.join(', ')}</span>
                  )}
                </div>
              )}
            </div>
          ))}

          {loading && (
            <div className="mr-4 rounded-xl border border-[var(--line)] bg-slate-50 px-3.5 py-2.5 text-xs text-[var(--muted)]">
              Analyzing {runId ? `${runId} evidence` : 'workspace telemetry'}…
            </div>
          )}
        </div>

        <form
          onSubmit={(event) => {
            event.preventDefault();
            void submitQuestion(question);
          }}
          className="border-t border-[var(--line)] bg-[var(--surface)] px-5 py-3.5"
        >
          <div className="flex gap-2">
            <input
              type="text"
              value={question}
              onChange={(event) => setQuestion(event.target.value)}
              disabled={loading}
              placeholder={
                runId
                  ? `Ask about ${runId} call sites, CVEs, or plans…`
                  : 'Ask about pending approvals, runs, or risk…'
              }
              className="flex-1 rounded-lg border border-[var(--line)] bg-white px-3 py-2 text-xs text-[var(--ink)] placeholder:text-[var(--muted)] focus:border-[var(--accent)] focus:outline-none"
            />
            <button
              type="submit"
              disabled={loading || !question.trim()}
              className="rounded-lg bg-[var(--accent)] px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-[var(--accent-ink)] disabled:opacity-50"
            >
              {loading ? 'Sending…' : 'Ask'}
            </button>
          </div>
        </form>
      </aside>
    </div>
  );
}

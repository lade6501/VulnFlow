/*
ui/src/components/ReportMarkdown.tsx
Renders report Markdown with GitHub-flavored formatting and safe markup handling.
*/

import Markdown, { type Components } from 'react-markdown';
import remarkGfm from 'remark-gfm';

const components: Components = {
  table: ({ children }) => (
    <div className="report-table-scroll" role="region" aria-label="Report table" tabIndex={0}>
      <table>{children}</table>
    </div>
  ),
  a: ({ href, children }) => href
    ? <a href={href} target="_blank" rel="noopener noreferrer">{children}</a>
    : <span>{children}</span>,
};

export default function ReportMarkdown({ markdown }: { markdown: string }) {
  return (
    <Markdown remarkPlugins={[remarkGfm]} components={components} skipHtml disallowedElements={['img']}>
      {markdown}
    </Markdown>
  );
}

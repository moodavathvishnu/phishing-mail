import React, { useState } from 'react';
import DOMPurify from 'dompurify';
import { FileText, Code2 } from 'lucide-react';

interface Props {
  htmlContent?: string;
  plainContent?: string;
}

export const SanitizedBody: React.FC<Props> = ({ htmlContent, plainContent }) => {
  const [viewMode, setViewMode] = useState<'html' | 'plain'>('html');

  // Check if htmlContent actually contains HTML tags
  const hasHtmlTags = Boolean(
    htmlContent && /<([a-z]+)(\s*[^>]*)?>/i.test(htmlContent)
  );

  const hasPlain = Boolean(plainContent && plainContent.trim().length > 0);
  const hasHtml = Boolean(htmlContent && htmlContent.trim().length > 0);

  // If only plain is available or viewMode is 'plain'
  if ((!hasHtmlTags && hasPlain) || (viewMode === 'plain' && hasPlain)) {
    return (
      <div className="space-y-3">
        {hasHtmlTags && hasPlain && (
          <div className="flex items-center gap-2 pb-2 border-b border-gray-100">
            <button
              onClick={() => setViewMode('html')}
              className="flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-lg text-gray-500 hover:text-gray-800 bg-gray-50 hover:bg-gray-100 transition cursor-pointer"
            >
              <Code2 className="w-3.5 h-3.5" />
              <span>Formatted HTML</span>
            </button>
            <button
              onClick={() => setViewMode('plain')}
              className="flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-lg bg-blue-50 text-blue-700 font-semibold transition cursor-pointer"
            >
              <FileText className="w-3.5 h-3.5" />
              <span>Plain Text</span>
            </button>
          </div>
        )}
        <div className="whitespace-pre-wrap font-sans text-sm text-gray-800 leading-relaxed max-w-3xl bg-gray-50/50 p-4 rounded-xl border border-gray-100">
          {plainContent}
        </div>
      </div>
    );
  }

  // Render HTML content
  if (hasHtmlTags && htmlContent) {
    const cleanHtml = DOMPurify.sanitize(htmlContent, {
      USE_PROFILES: { html: true },
      ADD_ATTR: ['target', 'rel', 'style', 'class', 'href', 'src', 'alt', 'width', 'height'],
      FORBID_TAGS: ['script', 'iframe', 'object', 'embed', 'form'],
    });

    return (
      <div className="space-y-3">
        {hasPlain && (
          <div className="flex items-center gap-2 pb-2 border-b border-gray-100">
            <button
              onClick={() => setViewMode('html')}
              className="flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-lg bg-blue-50 text-blue-700 font-semibold transition cursor-pointer"
            >
              <Code2 className="w-3.5 h-3.5" />
              <span>Formatted HTML</span>
            </button>
            <button
              onClick={() => setViewMode('plain')}
              className="flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-lg text-gray-500 hover:text-gray-800 bg-gray-50 hover:bg-gray-100 transition cursor-pointer"
            >
              <FileText className="w-3.5 h-3.5" />
              <span>Plain Text</span>
            </button>
          </div>
        )}
        <div
          className="email-body-content prose prose-sm max-w-none text-gray-800 text-sm leading-relaxed font-sans overflow-x-auto"
          dangerouslySetInnerHTML={{ __html: cleanHtml }}
        />
      </div>
    );
  }

  // Fallback for plain text or generic string
  const text = plainContent || htmlContent || 'No message content available.';

  return (
    <div className="whitespace-pre-wrap font-sans text-sm text-gray-800 leading-relaxed max-w-3xl p-4 bg-gray-50/50 rounded-xl border border-gray-100">
      {text}
    </div>
  );
};


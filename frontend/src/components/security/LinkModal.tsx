import React from 'react';
import { AlertOctagon, ExternalLink, X, ShieldAlert } from 'lucide-react';

interface Props {
  url: string;
  onClose: () => void;
}

export const LinkModal: React.FC<Props> = ({ url, onClose }) => {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-xs p-4">
      <div className="bg-white rounded-2xl max-w-lg w-full p-6 shadow-2xl border border-gray-100">
        <div className="flex items-center justify-between border-b border-gray-100 pb-3">
          <div className="flex items-center gap-2 text-red-600">
            <ShieldAlert className="w-5 h-5" />
            <h3 className="font-bold text-gray-900 text-base">Security Link Interception Warning</h3>
          </div>
          <button
            onClick={onClose}
            className="text-gray-400 hover:text-gray-600 rounded-full p-1 hover:bg-gray-100 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="mt-4">
          <div className="p-3 bg-red-50 border border-red-200 rounded-xl flex items-start gap-3">
            <AlertOctagon className="w-5 h-5 text-red-600 shrink-0 mt-0.5" />
            <div className="text-xs text-red-900 leading-relaxed">
              <p className="font-semibold">Untrusted External Destination Detected</p>
              <p className="mt-0.5">
                This link was extracted from an email analyzed by our security layer. Phishing attackers frequently use spoofed login pages to harvest credentials.
              </p>
            </div>
          </div>

          <div className="mt-4">
            <label className="text-xs font-semibold text-gray-500 uppercase tracking-wider">
              Destination URL:
            </label>
            <div className="p-3 mt-1 bg-gray-50 border border-gray-200 rounded-lg font-mono text-xs text-gray-800 break-all select-all">
              {url}
            </div>
          </div>
        </div>

        <div className="mt-6 flex items-center justify-end gap-3">
          <button
            onClick={onClose}
            className="px-4 py-2 rounded-xl text-xs font-semibold text-gray-700 bg-gray-100 hover:bg-gray-200 transition cursor-pointer"
          >
            Cancel (Stay Safe)
          </button>
          <a
            href={url}
            target="_blank"
            rel="noopener noreferrer"
            onClick={onClose}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-semibold text-white bg-red-600 hover:bg-red-700 transition"
          >
            I Understand the Risk, Open Link <ExternalLink className="w-3.5 h-3.5" />
          </a>
        </div>
      </div>
    </div>
  );
};

import React from 'react';

export const PROJECT_URL = 'https://github.com/zzzz0317/vowifigw/';

/**
 * Wordmark for the console. "VoWiFi" is kept in the primary text color and
 * "GW" in a muted accent so the two parts read as one plain, compact name.
 */
export const Brand: React.FC<{ className?: string }> = ({ className = '' }) => (
  <span className={`font-bold tracking-tight leading-none whitespace-nowrap ${className}`}>
    <span className="text-white">VoWiFi</span>
    <span className="text-indigo-400">GW</span>
  </span>
);

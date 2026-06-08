const STYLES: Record<string, React.CSSProperties> = {
  SPF_FAIL:                  { backgroundColor: '#b91c1c', color: '#fee2e2' },
  SPF_SOFTFAIL:              { backgroundColor: '#d97706', color: '#ffedd5' },
  DKIM_FAIL:                 { backgroundColor: '#b91c1c', color: '#fee2e2' },
  DMARC_FAIL:                { backgroundColor: '#b91c1c', color: '#fee2e2' },
  REPLY_TO_DOMAIN_MISMATCH:  { backgroundColor: '#ca8a04', color: '#fef9c3' },
  DISPLAY_NAME_SPOOF:        { backgroundColor: '#ca8a04', color: '#fef9c3' },
  URGENCY_KEYWORDS:          { backgroundColor: '#7e22ce', color: '#f3e8ff' },
  ANCHOR_TEXT_DOMAIN_MISMATCH: { backgroundColor: '#d97706', color: '#ffedd5' },
  SUSPICIOUS_TLD:            { backgroundColor: '#be185d', color: '#fce7f3' },
};

const DEFAULT_STYLE: React.CSSProperties = { backgroundColor: '#4b5563', color: '#f3f4f6' };

export default function FlagBadge({ flag }: { flag: string }) {
  const style = STYLES[flag] ?? DEFAULT_STYLE;
  return (
    <span style={{ ...style, display: 'inline-block', borderRadius: '4px',
                   padding: '1px 8px', fontSize: '0.75rem', fontFamily: 'monospace',
                   marginRight: '4px', marginBottom: '4px' }}>
      {flag}
    </span>
  );
}

import React from 'react';
import { render, screen } from '@testing-library/react';
import FlagBadge from './FlagBadge';

describe('FlagBadge', () => {
  it('renders the flag label', () => {
    render(<FlagBadge flag="SPF_FAIL" />);
    expect(screen.getByText('SPF_FAIL')).toBeInTheDocument();
  });

  it('applies red background for SPF_FAIL', () => {
    render(<FlagBadge flag="SPF_FAIL" />);
    const el = screen.getByText('SPF_FAIL');
    expect(el).toHaveStyle({ backgroundColor: '#b91c1c' });
  });

  it('applies orange background for SPF_SOFTFAIL', () => {
    render(<FlagBadge flag="SPF_SOFTFAIL" />);
    const el = screen.getByText('SPF_SOFTFAIL');
    expect(el).toHaveStyle({ backgroundColor: '#d97706' });
  });

  it('applies purple background for URGENCY_KEYWORDS', () => {
    render(<FlagBadge flag="URGENCY_KEYWORDS" />);
    const el = screen.getByText('URGENCY_KEYWORDS');
    expect(el).toHaveStyle({ backgroundColor: '#7e22ce' });
  });

  it('falls back to grey for unknown flags', () => {
    render(<FlagBadge flag="UNKNOWN_FLAG" />);
    const el = screen.getByText('UNKNOWN_FLAG');
    expect(el).toHaveStyle({ backgroundColor: '#4b5563' });
  });

  it('renders inline-block with spacing', () => {
    render(<FlagBadge flag="DKIM_FAIL" />);
    const el = screen.getByText('DKIM_FAIL');
    expect(el).toHaveStyle({ display: 'inline-block', marginRight: '4px' });
  });
});

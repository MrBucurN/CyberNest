import { fireEvent, render, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { FindingTable } from '../src/components';
import { translate } from '../src/locale';
import type { Finding } from '../src/types';

it('renders a bounded first page for a large finding list', () => {
  const findings: Finding[] = Array.from({ length: 10000 }, (_, i) => ({
    title: `Finding ${i}`,
    severity: 'HIGH',
    tool: 'bandit',
    category: 'source_code',
  }));
  const start = performance.now();
  render(
    <FindingTable findings={findings} onSelect={() => {}} t={(key) => translate('en', key)} />,
  );
  console.info(`10,000 findings, first 100 rows: ${(performance.now() - start).toFixed(1)} ms`);
  expect(screen.getAllByRole('row')).toHaveLength(101);
  fireEvent.click(screen.getByRole('button', { name: /Show more/ }));
  expect(screen.getAllByRole('row')).toHaveLength(201);
});

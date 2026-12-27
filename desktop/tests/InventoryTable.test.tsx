import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { InventoryTable } from '../src/InventoryTable';

describe('dependency inventory', () => {
  it('matches findings to the package version and manifest', () => {
    const select = vi.fn();
    const finding = {
      title: 'CVE-2025-12345',
      severity: 'HIGH',
      tool: 'pip-audit',
      category: 'dependency',
      affected_component: 'example_pkg',
      resolved_version: '1.0',
      file_path: 'requirements.txt',
    };
    render(
      <InventoryTable
        lang="en"
        onSelect={select}
        findings={[finding]}
        inventory={[
          { name: 'example-pkg', version: '1.0', source_file: 'requirements.txt', direct: true },
          { name: 'example-pkg', version: '2.0', source_file: 'other.txt', direct: false },
        ]}
      />,
    );
    expect(screen.getByText('No reported findings')).toBeInTheDocument();
    fireEvent.click(screen.getByText(/Reported findings/));
    fireEvent.click(screen.getByRole('button', { name: 'CVE-2025-12345' }));
    expect(select).toHaveBeenCalledWith(finding);
  });
});

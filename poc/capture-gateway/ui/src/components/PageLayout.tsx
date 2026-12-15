import { Typography } from '@arco-design/web-react';
import type { ReactNode } from 'react';

export interface PageLayoutProps {
  readonly title: string;
  /** Optional header action area (kept separate from the page description). */
  readonly action?: ReactNode;
  readonly children: ReactNode;
}

/** Page shell used by every route. */
export function PageLayout({ title, action, children }: PageLayoutProps) {
  return (
    <section className="page-layout" data-testid="page-layout">
      <header className="page-header">
        <Typography.Title heading={3}>{title}</Typography.Title>
        {action === undefined || action === null ? null : (
          <div className="page-header__action">{action}</div>
        )}
      </header>
      <div className="page-sections">{children}</div>
    </section>
  );
}

export interface PageSectionProps {
  readonly title: string;
  readonly children: ReactNode;
}

/** One titled section inside a page. */
export function PageSection({ title, children }: PageSectionProps) {
  return (
    <section className="page-section" data-testid="page-section">
      <Typography.Title heading={5}>{title}</Typography.Title>
      {children}
    </section>
  );
}

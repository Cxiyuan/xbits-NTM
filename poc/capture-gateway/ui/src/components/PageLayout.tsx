import { Typography } from '@arco-design/web-react';
import type { ReactNode } from 'react';

export interface PageLayoutProps {
  readonly title: string;
  readonly description?: ReactNode;
  readonly children: ReactNode;
}

/** Page shell used by every read-only route. */
export function PageLayout({ title, description, children }: PageLayoutProps) {
  return (
    <section className="page-layout" data-testid="page-layout">
      <header className="page-header">
        <Typography.Title heading={3}>{title}</Typography.Title>
        {description === undefined ? null : (
          <Typography.Paragraph type="secondary">{description}</Typography.Paragraph>
        )}
      </header>
      <div className="page-sections">{children}</div>
    </section>
  );
}

export interface PageSectionProps {
  readonly title: string;
  readonly description?: ReactNode;
  readonly children: ReactNode;
}

/** One titled section inside a page. */
export function PageSection({ title, description, children }: PageSectionProps) {
  return (
    <section className="page-section" data-testid="page-section">
      <Typography.Title heading={5}>{title}</Typography.Title>
      {description === undefined ? null : (
        <Typography.Paragraph type="secondary">{description}</Typography.Paragraph>
      )}
      {children}
    </section>
  );
}

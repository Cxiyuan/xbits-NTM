import { Typography } from '@arco-design/web-react';

export interface PagePlaceholderProps {
  readonly title: string;
}

/**
 * Route shell for P1. It intentionally shows no sample data and no action
 * buttons: page bodies land once the contract fixtures exist.
 */
export function PagePlaceholder({ title }: PagePlaceholderProps) {
  return (
    <section className="page-placeholder" data-testid="page-placeholder">
      <Typography.Title heading={3}>{title}</Typography.Title>
      <Typography.Paragraph type="secondary">数据接入待 fixture</Typography.Paragraph>
    </section>
  );
}

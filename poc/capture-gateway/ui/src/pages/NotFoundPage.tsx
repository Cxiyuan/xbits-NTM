import { PageLayout } from '../components/PageLayout';

export function NotFoundPage() {
  return (
    <PageLayout title="页面不存在">
      <p className="text-muted">路由不存在。</p>
    </PageLayout>
  );
}

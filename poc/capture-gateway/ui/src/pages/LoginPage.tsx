import { useState } from 'react';
import { Alert, Button, Card, Form, Input, Space, Typography } from '@arco-design/web-react';
import { useNavigate, useSearchParams } from 'react-router';
import { ApiError } from '../api/errors';
import { sanitizeReturnTo, toRouterPath, UI_BASE_PATH } from '../auth/returnTo';
import { login } from '../auth/session';

interface LoginFormValues {
  token: string;
}

function describeError(error: ApiError): string {
  const requestId = error.requestId === null ? '' : `（request_id: ${error.requestId}）`;
  return `${error.message}（${error.code}）${requestId}`;
}

/**
 * Exchanges the operator bearer credential for an HttpOnly session cookie.
 * The CSRF token from the response is kept in memory by the session store.
 */
export function LoginPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const [error, setError] = useState<ApiError | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const returnTo = sanitizeReturnTo(searchParams.get('return_to')) ?? `${UI_BASE_PATH}/`;

  const handleSubmit = async (values: LoginFormValues): Promise<void> => {
    setSubmitting(true);
    setError(null);
    try {
      await login(values.token);
      void navigate(toRouterPath(returnTo), { replace: true });
    } catch (cause) {
      setError(
        cause instanceof ApiError
          ? cause
          : new ApiError({ status: 0, code: 'UNKNOWN_ERROR', message: String(cause), requestId: null }),
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="login-page">
      <Card className="login-card">
        <Space direction="vertical" size="medium" className="login-card__body">
          <Typography.Title heading={3}>登录探针控制台</Typography.Title>
          <Typography.Paragraph type="secondary">
            使用部署时下发的 operator 访问令牌换取浏览器会话。
          </Typography.Paragraph>
          {error !== null && (
            <Alert type="error" content={describeError(error)} />
          )}
          <Form<LoginFormValues>
            layout="vertical"
            onSubmit={handleSubmit}
            disabled={submitting}
          >
            <Form.Item
              label="访问令牌"
              field="token"
              rules={[{ required: true, message: '请输入访问令牌' }]}
            >
              <Input.Password autoComplete="off" placeholder="operator bearer token" />
            </Form.Item>
            <Button type="primary" htmlType="submit" loading={submitting} long>
              登录
            </Button>
          </Form>
        </Space>
      </Card>
    </div>
  );
}

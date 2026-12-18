import { useState } from 'react';
import { Alert, Button, Card, Form, Input, Space, Typography } from '@arco-design/web-react';
import { useNavigate, useSearchParams } from 'react-router';
import { ApiError } from '../api/errors';
import { sanitizeReturnTo, toRouterPath, UI_BASE_PATH } from '../auth/returnTo';
import { login } from '../auth/session';

interface LoginFormValues {
  username: string;
  password: string;
}

/**
 * 404/501 mean the gateway does not expose the session endpoint at all. That
 * is a transport/deployment capability gap, not a rejected credential, so it
 * gets its own message and the UI never falls back to a local bypass.
 */
const SESSION_ENDPOINT_MISSING_STATUSES = new Set([404, 501]);

function describeError(error: ApiError): string {
  const requestId = error.requestId === null ? '' : `（request_id: ${error.requestId}）`;
  if (SESSION_ENDPOINT_MISSING_STATUSES.has(error.status)) {
    return `网关未提供会话接口（HTTP ${error.status}）${requestId}`;
  }
  if (error.status === 401) {
    return `用户名或密码错误${requestId}`;
  }
  if (error.status === 403) {
    return `账号不可用${requestId}`;
  }
  if (error.status === 429) {
    const seconds = error.retryAfterSeconds;
    return seconds === null || seconds === undefined
      ? `尝试过多${requestId}`
      : `尝试过多，请 ${seconds} 秒后重试${requestId}`;
  }
  if (error.status === 503) {
    if (error.code === 'console_uninitialized') {
      return `控制台尚未初始化${requestId}`;
    }
    if (error.code === 'console_auth_unavailable') {
      return `认证服务不可用${requestId}`;
    }
    return `服务不可用：${error.message}（${error.code}）${requestId}`;
  }
  const prefix = error.code === 'SERVICE_UNAVAILABLE' ? '服务不可用：' : '';
  return `${prefix}${error.message}（${error.code}）${requestId}`;
}

/**
 * Exchanges the operator username/password for an HttpOnly session cookie.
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
      await login(values.username, values.password);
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
            使用部署时下发的操作员账号登录。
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
              label="用户名"
              field="username"
              rules={[{ required: true, message: '请输入用户名' }]}
            >
              <Input
                autoComplete="username"
                placeholder="用户名"
                data-testid="login-username"
              />
            </Form.Item>
            <Form.Item
              label="密码"
              field="password"
              rules={[{ required: true, message: '请输入密码' }]}
            >
              <Input.Password
                autoComplete="current-password"
                placeholder="密码"
                data-testid="login-password"
              />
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

import { useEffect, useRef, useState } from 'react';
import { Alert, Button, Form, Input, Space } from '@arco-design/web-react';
import { useNavigate, useSearchParams } from 'react-router';
import { ApiError } from '../api/errors';
import {
  changePassword,
  describePasswordChangeError,
  PasswordIdempotencyKey,
  passwordChangeSuccessMessage,
  validateNewPassword,
  type PasswordChangeError,
} from '../auth/password';
import { sanitizeReturnTo, toRouterPath, UI_BASE_PATH } from '../auth/returnTo';
import { useSession } from '../auth/useSession';
import { PageLayout, PageSection } from '../components/PageLayout';

interface ChangePasswordFormValues {
  currentPassword: string;
  newPassword: string;
  confirmPassword: string;
  bootstrapToken: string;
}

interface PasswordChangeSuccess {
  readonly rootRotated: boolean;
}

const RETURN_DELAY_MS = 1_600;

/**
 * Both the forced first-login flow and the voluntary change-password flow use
 * this page. The forced variant has no AppShell navigation (see AppShell) and
 * carries a single explanatory banner at the top.
 */
export function ChangePasswordPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const session = useSession();
  const [form] = Form.useForm<ChangePasswordFormValues>();
  const [error, setError] = useState<PasswordChangeError | null>(null);
  const [success, setSuccess] = useState<PasswordChangeSuccess | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const inFlightRef = useRef(false);
  const keyManagerRef = useRef<PasswordIdempotencyKey | null>(null);
  if (keyManagerRef.current === null) {
    keyManagerRef.current = new PasswordIdempotencyKey();
  }

  const returnTo = sanitizeReturnTo(searchParams.get('return_to')) ?? `${UI_BASE_PATH}/`;
  const forced = session.passwordChangeRequired;

  useEffect(() => {
    if (success === null) {
      return;
    }
    const timer = setTimeout(() => {
      void navigate(toRouterPath(returnTo), { replace: true });
    }, RETURN_DELAY_MS);
    return () => {
      clearTimeout(timer);
    };
  }, [navigate, returnTo, success]);

  const handleSubmit = async (values: ChangePasswordFormValues): Promise<void> => {
    // The button is disabled while submitting, but a double click can land
    // before React re-renders; ignore the duplicate request outright.
    if (inFlightRef.current) {
      return;
    }
    setError(null);
    form.setFields({
      currentPassword: { error: undefined },
      newPassword: { error: undefined },
    });
    const validation = validateNewPassword(
      values.currentPassword,
      values.newPassword,
      values.confirmPassword,
    );
    if (validation !== null) {
      setError({ kind: 'error', message: validation });
      return;
    }
    inFlightRef.current = true;
    setSubmitting(true);
    const keyManager = keyManagerRef.current as PasswordIdempotencyKey;
    try {
      const idempotencyKey = await keyManager.keyFor(
        values.currentPassword,
        values.newPassword,
        values.bootstrapToken,
      );
      const payload = await changePassword(
        values.currentPassword,
        values.newPassword,
        values.bootstrapToken,
        idempotencyKey,
      );
      keyManager.discard();
      setSuccess({ rootRotated: payload.root_password_rotated });
    } catch (cause) {
      // Network/5xx outcomes are uncertain: keep the key so a retry cannot
      // rotate root twice. Committed or definitely-rejected outcomes clear it.
      const terminal =
        cause instanceof ApiError && cause.status !== 0 && cause.status < 500;
      if (terminal) {
        keyManager.discard();
      }
      if (cause instanceof ApiError) {
        const mapped = describePasswordChangeError(cause, forced);
        if (mapped.field === 'current_password') {
          form.setFields({
            currentPassword: { error: { message: mapped.message } },
          });
          setError(null);
        } else if (mapped.field === 'new_password') {
          form.setFields({
            newPassword: { error: { message: mapped.message } },
          });
          setError(null);
        } else {
          setError(mapped);
        }
      } else {
        setError({ kind: 'error', message: '改密失败，请重试' });
      }
    } finally {
      inFlightRef.current = false;
      setSubmitting(false);
    }
  };

  return (
    <PageLayout title="修改密码">
      {forced ? (
        <div
          className="attention-banner attention-banner--warning"
          role="status"
          data-testid="forced-password-notice"
        >
          首次登录需修改初始密码
        </div>
      ) : null}
      {success !== null ? (
        <div data-testid="password-change-success">
          <Alert
            type="success"
            showIcon
            content={passwordChangeSuccessMessage(success.rootRotated)}
          />
          <div className="password-change__return">
            <Button
              type="primary"
              htmlType="button"
              onClick={() => void navigate(toRouterPath(returnTo), { replace: true })}
              data-testid="password-change-return"
            >
              返回控制台
            </Button>
          </div>
        </div>
      ) : null}
      {error !== null ? (
        <div
          className={
            error.kind === 'capability_unavailable'
              ? 'capability-unavailable password-change__error'
              : 'attention-banner attention-banner--warning password-change__error'
          }
          role="alert"
          data-testid="password-change-error"
          data-error-kind={error.kind}
        >
          {error.message}
        </div>
      ) : null}
      <PageSection title="账号密码">
        <Form<ChangePasswordFormValues>
          form={form}
          layout="vertical"
          onSubmit={handleSubmit}
          disabled={submitting || success !== null}
        >
          <Form.Item
            label="当前密码"
            field="currentPassword"
            rules={[{ required: true, message: '请输入当前密码' }]}
          >
            <Input.Password
              autoComplete="current-password"
              placeholder="当前密码"
              data-testid="password-current"
            />
          </Form.Item>
          <Form.Item
            label="新密码"
            field="newPassword"
            rules={[{ required: true, message: '请输入新密码' }]}
          >
            <Input.Password
              autoComplete="new-password"
              placeholder="至少 12 位"
              data-testid="password-new"
            />
          </Form.Item>
          <Form.Item
            label="确认新密码"
            field="confirmPassword"
            rules={[{ required: true, message: '请再次输入新密码' }]}
          >
            <Input.Password
              autoComplete="new-password"
              placeholder="再次输入新密码"
              data-testid="password-confirm"
            />
          </Form.Item>
          {forced ? (
            <Form.Item
              label="bootstrap 令牌"
              field="bootstrapToken"
              rules={[{ required: true, message: '请输入 bootstrap 令牌' }]}
              extra="安装控制台显示的一次性令牌"
            >
              <Input.Password
                autoComplete="off"
                placeholder="安装控制台的一次性令牌"
                data-testid="password-bootstrap-token"
              />
            </Form.Item>
          ) : null}
          <Space>
            <Button
              type="primary"
              htmlType="submit"
              loading={submitting}
              disabled={success !== null}
              data-testid="password-submit"
            >
              修改密码
            </Button>
          </Space>
        </Form>
        <p className="password-change__hint">
          新密码至少 12 位，且不得与当前密码或初始密码相同。
        </p>
      </PageSection>
    </PageLayout>
  );
}

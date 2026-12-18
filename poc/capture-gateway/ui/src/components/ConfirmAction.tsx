import { Popconfirm } from '@arco-design/web-react';
import { useRef, useState, type ReactNode } from 'react';

export interface ConfirmActionProps {
  readonly title: ReactNode;
  readonly children: ReactNode;
  /**
   * Confirm handler. Return `false` (or resolve to `false`) to keep the
   * popover open after the action, e.g. when a re-authentication request
   * failed and the user must correct the credential.
   */
  readonly onConfirm: () => void | boolean | Promise<void | boolean>;
  readonly onCancel?: () => void;
  readonly okText?: string;
  readonly cancelText?: string;
  readonly disabled?: boolean;
  /** Optional extra form/body rendered inside the confirmation popover. */
  readonly content?: ReactNode;
  /** Controlled visibility; pass together with onVisibleChange. */
  readonly popupVisible?: boolean;
  readonly onVisibleChange?: (visible: boolean) => void;
  /** Locks both buttons and shows the confirm spinner while in flight. */
  readonly confirmLoading?: boolean;
}

/**
 * Shared Popconfirm wrapper for restart/cancel style actions. When the parent
 * controls visibility, an async `onConfirm` can reject the close by resolving
 * to `false`; Arco would otherwise close as soon as the promise settles.
 */
export function ConfirmAction({
  title,
  children,
  onConfirm,
  onCancel,
  okText = '确认',
  cancelText = '取消',
  disabled = false,
  content,
  popupVisible,
  onVisibleChange,
  confirmLoading = false,
}: ConfirmActionProps) {
  const [pending, setPending] = useState(false);
  const inFlightRef = useRef(false);
  const keepOpenRef = useRef(false);
  const busy = confirmLoading || pending;
  const controlled = popupVisible !== undefined;

  const handleConfirm = async (): Promise<void> => {
    if (inFlightRef.current) {
      // Keep the popover in place and swallow Arco's potential double close.
      keepOpenRef.current = controlled;
      return;
    }
    inFlightRef.current = true;
    setPending(true);
    try {
      const result = await onConfirm();
      if (result === false) {
        keepOpenRef.current = true;
      }
    } finally {
      inFlightRef.current = false;
      setPending(false);
    }
  };

  const handleVisibleChange = (visible: boolean): void => {
    if (!visible && keepOpenRef.current) {
      // The promise just settled with "stay open": ignore the auto-close that
      // Arco triggers after `onOk` resolves. The parent keeps popupVisible.
      keepOpenRef.current = false;
      return;
    }
    onVisibleChange?.(visible);
  };

  const visibilityProps = controlled
    ? { popupVisible, onVisibleChange: handleVisibleChange }
    : {};

  return (
    <Popconfirm
      title={title}
      content={content}
      okText={okText}
      cancelText={cancelText}
      disabled={disabled}
      onOk={handleConfirm}
      onCancel={onCancel}
      okButtonProps={{ loading: busy, disabled: busy }}
      cancelButtonProps={{ disabled: busy }}
      {...visibilityProps}
    >
      {children}
    </Popconfirm>
  );
}

import { Popconfirm } from '@arco-design/web-react';
import type { ReactNode } from 'react';

export interface ConfirmActionProps {
  readonly title: ReactNode;
  readonly children: ReactNode;
  readonly onConfirm: () => void | Promise<void>;
  readonly onCancel?: () => void;
  readonly okText?: string;
  readonly cancelText?: string;
  readonly disabled?: boolean;
  /** Optional extra form/body rendered inside the confirmation popover. */
  readonly content?: ReactNode;
}

/** Shared Popconfirm wrapper for restart/cancel style actions. */
export function ConfirmAction({
  title,
  children,
  onConfirm,
  onCancel,
  okText = '确认',
  cancelText = '取消',
  disabled = false,
  content,
}: ConfirmActionProps) {
  return (
    <Popconfirm
      title={title}
      content={content}
      okText={okText}
      cancelText={cancelText}
      disabled={disabled}
      onOk={() => onConfirm()}
      onCancel={onCancel}
    >
      {children}
    </Popconfirm>
  );
}

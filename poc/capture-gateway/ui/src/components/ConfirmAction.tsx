import { Popconfirm } from '@arco-design/web-react';
import type { ReactNode } from 'react';

export interface ConfirmActionProps {
  readonly title: ReactNode;
  readonly children: ReactNode;
  readonly onConfirm: () => void | Promise<void>;
  readonly okText?: string;
  readonly cancelText?: string;
  readonly disabled?: boolean;
}

/** Shared Popconfirm wrapper for restart/cancel style actions. */
export function ConfirmAction({
  title,
  children,
  onConfirm,
  okText = '确认',
  cancelText = '取消',
  disabled = false,
}: ConfirmActionProps) {
  return (
    <Popconfirm
      title={title}
      okText={okText}
      cancelText={cancelText}
      disabled={disabled}
      onOk={() => onConfirm()}
    >
      {children}
    </Popconfirm>
  );
}

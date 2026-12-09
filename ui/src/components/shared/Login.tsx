import { Alert, Avatar, Button, Card, Flex, Form, Input, Modal, Typography } from "antd";
import { useState } from "react";

import { createApiToken, isUnauthorizedError } from "src/adapters/api/auth";
import IconAlert from "src/assets/icons/alert-circle.svg?react";
import { useEnvContext } from "src/contexts/Env";
import { LOG_IN, VALUE_REQUIRED } from "src/utils/constants";

type LoginFormData = {
  password: string;
  username: string;
};

type LoginProps = {
  // Receives the authorization to send with the API requests: "Bearer <API token>".
  onLogin: (authorization: string) => void;
};

// The login page, shown when the user has no valid API token yet.
export function Login({ onLogin }: LoginProps) {
  const env = useEnvContext();

  return (
    <Flex align="center" className="bg-light" justify="center" style={{ minHeight: "100vh" }}>
      <Card style={{ margin: 16, maxWidth: 400, width: "100%" }}>
        <Flex gap={24} vertical>
          <Flex align="center" gap={12}>
            <Avatar shape="square" size="large" src={env.issuer.logo} style={{ flexShrink: 0 }} />

            <Flex vertical>
              <Typography.Title level={4} style={{ margin: 0 }}>
                {env.issuer.name}
              </Typography.Title>

              <Typography.Text type="secondary">
                Log in with the issuer node API credentials
              </Typography.Text>
            </Flex>
          </Flex>

          <LoginForm onLogin={onLogin} />
        </Flex>
      </Card>
    </Flex>
  );
}

// Shown over the app when the API token expires while the user works: the app stays mounted, so whatever the user
// was doing (e.g. a half-filled form) is still there after logging in again.
export function LoginModal({ onLogin }: LoginProps) {
  return (
    <Modal
      centered
      closable={false}
      footer={null}
      keyboard={false}
      maskClosable={false}
      open
      title="Your session has expired"
    >
      <Flex gap={24} vertical>
        <Typography.Text type="secondary">
          Log in again to continue where you left off.
        </Typography.Text>

        <LoginForm onLogin={onLogin} />
      </Flex>
    </Modal>
  );
}

function LoginForm({ onLogin }: LoginProps) {
  const env = useEnvContext();
  const [error, setError] = useState<string>();
  const [isLoggingIn, setIsLoggingIn] = useState(false);

  const onFinish = async ({ password, username }: LoginFormData) => {
    setError(undefined);
    setIsLoggingIn(true);

    const response = await createApiToken({ env, password, username });

    setIsLoggingIn(false);

    if (response.success) {
      onLogin(`Bearer ${response.data}`);
    } else {
      setError(
        isUnauthorizedError(response.error)
          ? "Invalid username or password."
          : `The issuer node API could not be reached: ${response.error.message}`
      );
    }
  };

  return (
    <Flex gap={24} vertical>
      {error && <Alert icon={<IconAlert />} message={error} showIcon type="error" />}

      <Form<LoginFormData> layout="vertical" onFinish={(values) => void onFinish(values)}>
        <Form.Item
          label="Username"
          name="username"
          rules={[{ message: VALUE_REQUIRED, required: true }]}
        >
          <Input autoComplete="username" autoFocus />
        </Form.Item>

        <Form.Item
          label="Password"
          name="password"
          rules={[{ message: VALUE_REQUIRED, required: true }]}
        >
          <Input.Password autoComplete="current-password" />
        </Form.Item>

        <Button block htmlType="submit" loading={isLoggingIn} type="primary">
          {LOG_IN}
        </Button>
      </Form>
    </Flex>
  );
}

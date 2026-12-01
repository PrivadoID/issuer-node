import { Alert, Avatar, Button, Card, Flex, Form, Input, Typography } from "antd";
import { useState } from "react";

import { checkApiAccess, isUnauthorizedError } from "src/adapters/api/auth";
import { buildBasicAuthorization } from "src/adapters/api/client";
import IconAlert from "src/assets/icons/alert-circle.svg?react";
import { useEnvContext } from "src/contexts/Env";
import { LOG_IN, VALUE_REQUIRED } from "src/utils/constants";

type LoginFormData = {
  password: string;
  username: string;
};

export function Login({ onLogin }: { onLogin: (authorization: string) => void }) {
  const env = useEnvContext();
  const [error, setError] = useState<string>();
  const [isLoggingIn, setIsLoggingIn] = useState(false);

  const onFinish = async ({ password, username }: LoginFormData) => {
    setError(undefined);
    setIsLoggingIn(true);

    const authorization = buildBasicAuthorization({ password, username });
    const response = await checkApiAccess({ authorization, env });

    setIsLoggingIn(false);

    if (response.success) {
      onLogin(authorization);
    } else {
      setError(
        isUnauthorizedError(response.error)
          ? "Invalid username or password."
          : `The issuer node API could not be reached: ${response.error.message}`
      );
    }
  };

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
      </Card>
    </Flex>
  );
}

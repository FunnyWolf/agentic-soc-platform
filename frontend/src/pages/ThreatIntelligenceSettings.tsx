import {useCallback, useEffect, useState} from 'react'
import {Alert, Button, Card, Form, Input, Space, Switch, Tabs} from 'antd'
import {message} from '../utils/appMessage'
import {ChartNetwork, SatelliteDish, ShieldCheck} from 'lucide-react'
import client from '../api/client'

interface AlienVaultOTXConfig {
  enabled: boolean
  api_key: string
  api_key_configured: boolean
  base_url: string
  proxy: string
  updated_at?: string
}

interface OpenCTIConfig {
  enabled: boolean
  url: string
  token: string
  token_configured: boolean
  ssl_verify: boolean
  proxy: string
  updated_at?: string
}

interface AbuseIPDBConfig {
  enabled: boolean
  api_key: string
  api_key_configured: boolean
  proxy: string
  updated_at?: string
}

interface ProviderTestResult {
  success: boolean
  detail: string
  response_preview?: string
}

function initialOTXValues(): AlienVaultOTXConfig {
  return {
    enabled: false,
    api_key: '',
    api_key_configured: false,
    base_url: 'https://otx.alienvault.com/api/v1',
    proxy: '',
  }
}

function initialOpenCTIValues(): OpenCTIConfig {
  return {
    enabled: false,
    url: 'http://localhost:8080',
    token: '',
    token_configured: false,
    ssl_verify: false,
    proxy: '',
  }
}

function initialAbuseIPDBValues(): AbuseIPDBConfig {
  return {
    enabled: false,
    api_key: '',
    api_key_configured: false,
    proxy: '',
  }
}

function apiErrorMessage(error: unknown, fallback: string) {
  const response = error as { response?: { data?: unknown } }
  const data = response.response?.data
  if (!data) return fallback
  if (typeof data === 'string') return data
  if (typeof data === 'object') {
    const detail = (data as { detail?: unknown }).detail
    if (typeof detail === 'string') return detail
    return JSON.stringify(data)
  }
  return fallback
}

export default function ThreatIntelligenceSettings() {
  const [otxForm] = Form.useForm<AlienVaultOTXConfig>()
  const [openctiForm] = Form.useForm<OpenCTIConfig>()
  const [abuseipdbForm] = Form.useForm<AbuseIPDBConfig>()
  const [loading, setLoading] = useState(false)
  const [savingProvider, setSavingProvider] = useState<string | null>(null)
  const [testingProvider, setTestingProvider] = useState<string | null>(null)

  const loadConfig = useCallback(async () => {
    setLoading(true)
    try {
      const [otxResponse, openctiResponse, abuseipdbResponse] = await Promise.all([
        client.get<AlienVaultOTXConfig>('/settings/threat-intel/otx/', {
          params: { reveal_secrets: true },
        }),
        client.get<OpenCTIConfig>('/settings/threat-intel/opencti/', {
          params: { reveal_secrets: true },
        }),
        client.get<AbuseIPDBConfig>('/settings/threat-intel/abuseipdb/', {
          params: { reveal_secrets: true },
        }),
      ])
      otxForm.setFieldsValue({ ...initialOTXValues(), ...otxResponse.data })
      openctiForm.setFieldsValue({ ...initialOpenCTIValues(), ...openctiResponse.data })
      abuseipdbForm.setFieldsValue({ ...initialAbuseIPDBValues(), ...abuseipdbResponse.data })
    } catch (error: unknown) {
      message.error(apiErrorMessage(error, 'Không thể tải cấu hình tình báo mối đe dọa'))
    } finally {
      setLoading(false)
    }
  }, [abuseipdbForm, openctiForm, otxForm])

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    loadConfig()
  }, [loadConfig])

  const saveOTXConfig = async () => {
    setSavingProvider('otx')
    try {
      const values = await otxForm.validateFields()
      const { data } = await client.patch<AlienVaultOTXConfig>('/settings/threat-intel/otx/', {
        ...values,
        api_key: values.api_key || '',
        proxy: values.proxy || '',
      })
      otxForm.setFieldsValue({ ...initialOTXValues(), ...data, api_key: values.api_key || '' })
      message.success('Đã lưu cấu hình AlienVault OTX')
    } catch (error: unknown) {
      message.error(apiErrorMessage(error, 'Lưu cấu hình AlienVault OTX thất bại'))
    } finally {
      setSavingProvider(null)
    }
  }

  const testOTXConfig = async () => {
    setTestingProvider('otx')
    try {
      const values = await otxForm.validateFields()
      const { data } = await client.post<ProviderTestResult>('/settings/threat-intel/otx/test/', {
        ...values,
        api_key: values.api_key || '',
        proxy: values.proxy || '',
      })
      if (data.success) message.success(data.detail)
      else message.error(data.detail)
    } catch (error: unknown) {
      message.error(apiErrorMessage(error, 'Kiểm tra cấu hình AlienVault OTX thất bại'))
    } finally {
      setTestingProvider(null)
    }
  }

  const saveOpenCTIConfig = async () => {
    setSavingProvider('opencti')
    try {
      const values = await openctiForm.validateFields()
      const { data } = await client.patch<OpenCTIConfig>('/settings/threat-intel/opencti/', {
        ...values,
        token: values.token || '',
        proxy: values.proxy || '',
      })
      openctiForm.setFieldsValue({ ...initialOpenCTIValues(), ...data, token: values.token || '' })
      message.success('Đã lưu cấu hình OpenCTI')
    } catch (error: unknown) {
      message.error(apiErrorMessage(error, 'Lưu cấu hình OpenCTI thất bại'))
    } finally {
      setSavingProvider(null)
    }
  }

  const testOpenCTIConfig = async () => {
    setTestingProvider('opencti')
    try {
      const values = await openctiForm.validateFields()
      const { data } = await client.post<ProviderTestResult>('/settings/threat-intel/opencti/test/', {
        ...values,
        token: values.token || '',
        proxy: values.proxy || '',
      })
      if (data.success) message.success(data.detail)
      else message.error(data.detail)
    } catch (error: unknown) {
      message.error(apiErrorMessage(error, 'Kiểm tra cấu hình OpenCTI thất bại'))
    } finally {
      setTestingProvider(null)
    }
  }

  const saveAbuseIPDBConfig = async () => {
    setSavingProvider('abuseipdb')
    try {
      const values = await abuseipdbForm.validateFields()
      const { data } = await client.patch<AbuseIPDBConfig>('/settings/threat-intel/abuseipdb/', {
        ...values,
        api_key: values.api_key || '',
        proxy: values.proxy || '',
      })
      abuseipdbForm.setFieldsValue({ ...initialAbuseIPDBValues(), ...data, api_key: values.api_key || '' })
      message.success('Đã lưu cấu hình AbuseIPDB')
    } catch (error: unknown) {
      message.error(apiErrorMessage(error, 'Lưu cấu hình AbuseIPDB thất bại'))
    } finally {
      setSavingProvider(null)
    }
  }

  const testAbuseIPDBConfig = async () => {
    setTestingProvider('abuseipdb')
    try {
      const values = await abuseipdbForm.validateFields()
      const { data } = await client.post<ProviderTestResult>('/settings/threat-intel/abuseipdb/test/', {
        ...values,
        api_key: values.api_key || '',
        proxy: values.proxy || '',
      })
      if (data.success) message.success(data.detail)
      else message.error(data.detail)
    } catch (error: unknown) {
      message.error(apiErrorMessage(error, 'Kiểm tra cấu hình AbuseIPDB thất bại'))
    } finally {
      setTestingProvider(null)
    }
  }

  return (
    <div style={{ height: '100%', minHeight: 0, overflow: 'auto' }}>
      <Tabs
        items={[
          {
            key: 'otx',
            label: 'AlienVault OTX',
            icon: <SatelliteDish size={16} />,
            children: (
              <Card loading={loading}>
                <Form form={otxForm} layout="vertical" initialValues={initialOTXValues()} style={{ maxWidth: 760 }}>
                  <Form.Item name="enabled" label="Bật" valuePropName="checked">
                    <Switch />
                  </Form.Item>
                  <Form.Item name="base_url" label="Base URL" rules={[{ required: true }, { type: 'url' }]}>
                    <Input placeholder="https://otx.alienvault.com/api/v1" />
                  </Form.Item>
                  <Form.Item name="api_key" label="API Key" rules={[{ required: true, message: 'API key là bắt buộc' }]}>
                    <Input.Password autoComplete="new-password" />
                  </Form.Item>
                  <Form.Item name="proxy" label="Proxy">
                    <Input placeholder="http://127.0.0.1:7890" />
                  </Form.Item>
                  <Space>
                    <Button onClick={testOTXConfig} loading={testingProvider === 'otx'}>Kiểm tra</Button>
                    <Button type="primary" onClick={saveOTXConfig} loading={savingProvider === 'otx'}>Lưu</Button>
                  </Space>
                </Form>
              </Card>
            ),
          },
          {
            key: 'opencti',
            label: 'OpenCTI',
            icon: <ChartNetwork size={16} />,
            children: (
              <Card loading={loading}>
                <Form form={openctiForm} layout="vertical" initialValues={initialOpenCTIValues()} style={{ maxWidth: 760 }}>
                  <Form.Item name="enabled" label="Bật" valuePropName="checked">
                    <Switch />
                  </Form.Item>
                  <Form.Item name="url" label="Base URL" rules={[{ required: true }, { type: 'url' }]}>
                    <Input placeholder="http://localhost:8080" />
                  </Form.Item>
                  <Form.Item name="token" label="API Token" rules={[{ required: true, message: 'API token là bắt buộc' }]}>
                    <Input.Password autoComplete="new-password" />
                  </Form.Item>
                  <Form.Item name="ssl_verify" label="Xác minh SSL" valuePropName="checked">
                    <Switch />
                  </Form.Item>
                  <Form.Item name="proxy" label="Proxy">
                    <Input placeholder="http://127.0.0.1:7890" />
                  </Form.Item>
                  <Space>
                    <Button onClick={testOpenCTIConfig} loading={testingProvider === 'opencti'}>Kiểm tra</Button>
                    <Button type="primary" onClick={saveOpenCTIConfig} loading={savingProvider === 'opencti'}>Lưu</Button>
                  </Space>
                </Form>
              </Card>
            ),
          },
          {
            key: 'abuseipdb',
            label: 'AbuseIPDB',
            icon: <ShieldCheck size={16} />,
            children: (
              <Card loading={loading}>
                <Alert
                  type="info"
                  showIcon
                  title={(
                    <span>
                      Chỉ tra cứu IP public; key được cấp từ tài khoản riêng của{' '}
                      <a href="https://www.abuseipdb.com/register" target="_blank" rel="noreferrer">AbuseIPDB</a>.
                    </span>
                  )}
                  style={{ marginBottom: 16 }}
                />
                <Form form={abuseipdbForm} layout="vertical" initialValues={initialAbuseIPDBValues()} style={{ maxWidth: 760 }}>
                  <Form.Item name="enabled" label="Bật" valuePropName="checked">
                    <Switch />
                  </Form.Item>
                  <Form.Item name="api_key" label="API Key" rules={[{ required: true, message: 'API key là bắt buộc' }]}>
                    <Input.Password autoComplete="new-password" />
                  </Form.Item>
                  <Form.Item name="proxy" label="Proxy">
                    <Input placeholder="http://127.0.0.1:7890" />
                  </Form.Item>
                  <Space>
                    <Button onClick={testAbuseIPDBConfig} loading={testingProvider === 'abuseipdb'}>Kiểm tra</Button>
                    <Button type="primary" onClick={saveAbuseIPDBConfig} loading={savingProvider === 'abuseipdb'}>Lưu</Button>
                  </Space>
                </Form>
              </Card>
            ),
          },
        ]}
      />
    </div>
  )
}

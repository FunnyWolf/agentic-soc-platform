import {type CSSProperties, useCallback, useEffect, useMemo, useRef, useState} from 'react'
import {Alert, Button, Checkbox, Empty, Input, Modal, Space, Table, Tag, theme, Tooltip, Typography} from 'antd'
import {message} from '../utils/appMessage'
import {ReloadOutlined, SearchOutlined, ThunderboltOutlined} from '@ant-design/icons'
import type {ColumnsType} from 'antd/es/table'
import client from '../api/client'
import OverflowTags from './OverflowTags'
import {localizeChoiceLabel} from '../utils/i18n'
import {comfortableTagProps} from '../utils/tagStyles'
import {severityTag} from '../utils/recordDisplay'

type RecordRow = Record<string, unknown>

interface PlaybookDefinition {
  name: string
  description: string
  tags: string[]
  risk_level: 'Low' | 'Medium' | 'High' | 'Critical'
}

interface CasePlaybookActionProps {
  record: RecordRow
  disabled?: boolean
  buttonStyle?: CSSProperties
  refreshRecord: () => void
}

interface CasePlaybookRunModalProps {
  open: boolean
  caseId: string
  initialPlaybookName?: string
  initialUserInput?: string
  onClose: () => void
  onSubmitted?: () => void
}

const PLAYBOOK_TAG_COLORS: Record<string, string> = {
  System: 'gold',
  LLM: 'purple',
  Case: 'green',
  Knowledge: 'magenta',
  CMDB: 'geekblue',
  'Threat Intel': 'volcano',
  Enrichment: 'cyan',
}

function isObjectRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function apiErrorMessage(error: unknown, fallback: string) {
  const data = (error as { response?: { data?: unknown } }).response?.data
  if (typeof data === 'string') return data
  if (isObjectRecord(data) && typeof data.detail === 'string') return data.detail
  return fallback
}

function normalizeTags(tags: unknown) {
  return Array.isArray(tags)
    ? tags.map((tag) => String(tag).trim()).filter(Boolean)
    : []
}

function PlaybookTags({ tags }: { tags: unknown }) {
  return <OverflowTags items={normalizeTags(tags)} getColor={(tag) => PLAYBOOK_TAG_COLORS[tag] || 'blue'} />
}

export function CasePlaybookRunModal({
  open,
  caseId,
  initialPlaybookName,
  initialUserInput,
  onClose,
  onSubmitted,
}: CasePlaybookRunModalProps) {
  const { token } = theme.useToken()
  const [definitions, setDefinitions] = useState<PlaybookDefinition[]>([])
  const [selectedName, setSelectedName] = useState(initialPlaybookName || '')
  const [userInput, setUserInput] = useState(initialUserInput || '')
  const [loading, setLoading] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [dryRun, setDryRun] = useState(false)
  const [loadError, setLoadError] = useState('')
  const requestIdRef = useRef(0)

  const selectedDefinition = useMemo(
    () => definitions.find((definition) => definition.name === selectedName) || null,
    [definitions, selectedName],
  )
  const tagFilters = useMemo(() => {
    const tags = new Set<string>()
    definitions.forEach((definition) => {
      normalizeTags(definition.tags).forEach((tag) => tags.add(tag))
    })
    return [...tags].sort((left, right) => left.localeCompare(right)).map((tag) => ({
      text: <Tag {...comfortableTagProps} color={PLAYBOOK_TAG_COLORS[tag] || 'blue'} style={{ marginInlineEnd: 0 }}>{tag}</Tag>,
      value: tag,
    }))
  }, [definitions])

  const loadDefinitions = useCallback(() => {
    const requestId = requestIdRef.current + 1
    requestIdRef.current = requestId
    setLoading(true)
    setLoadError('')

    client.get<PlaybookDefinition[]>('/playbooks/definitions/')
      .then(({ data }) => {
        if (requestId !== requestIdRef.current) return
        setDefinitions(data)
        setSelectedName((current) => (
          current && data.some((definition) => definition.name === current)
            ? current
            : data[0]?.name || ''
        ))
      })
      .catch((error) => {
        if (requestId !== requestIdRef.current) return
        setDefinitions([])
        setSelectedName('')
        setLoadError(apiErrorMessage(error, 'Không thể tải danh sách Playbook'))
      })
      .finally(() => {
        if (requestId === requestIdRef.current) setLoading(false)
      })
  }, [])

  useEffect(() => {
    if (!open) return
    // eslint-disable-next-line react-hooks/set-state-in-effect
    loadDefinitions()

    return () => {
      requestIdRef.current += 1
    }
  }, [loadDefinitions, open])

  const columns = useMemo<ColumnsType<PlaybookDefinition>>(() => [
    {
      title: 'Playbook',
      dataIndex: 'name',
      width: 280,
      filterDropdown: ({ selectedKeys, setSelectedKeys, confirm, clearFilters }) => (
        <div style={{ padding: 8, width: 280 }} onKeyDown={(event) => event.stopPropagation()}>
          <Input.Search
            autoFocus
            allowClear
            placeholder="Tìm Playbook"
            value={String(selectedKeys[0] || '')}
            onChange={(event) => setSelectedKeys(event.target.value ? [event.target.value] : [])}
            onSearch={() => confirm({ closeDropdown: true })}
          />
          <Space style={{ marginTop: 8, justifyContent: 'flex-end', width: '100%' }}>
            <Button size="small" onClick={() => {
              clearFilters?.({ confirm: true, closeDropdown: true })
            }}>
              Đặt lại
            </Button>
            <Button type="primary" size="small" icon={<SearchOutlined />} onClick={() => confirm({ closeDropdown: true })}>
              Tìm
            </Button>
          </Space>
        </div>
      ),
      filterIcon: (filtered) => <SearchOutlined style={{ color: filtered ? '#1677ff' : undefined }} />,
      onFilter: (filterValue, definition) => {
        const keyword = String(filterValue).trim().toLowerCase()
        if (!keyword) return true
        return [
          definition.name,
          definition.description,
          definition.risk_level,
          ...normalizeTags(definition.tags),
        ].some((value) => value.toLowerCase().includes(keyword))
      },
      render: (name: string) => <Typography.Text strong>{name}</Typography.Text>,
    },
    {
      title: 'Rủi ro',
      dataIndex: 'risk_level',
      width: 140,
      filters: ['Low', 'Medium', 'High', 'Critical'].map((riskLevel) => ({
        text: localizeChoiceLabel(riskLevel),
        value: riskLevel,
      })),
      onFilter: (filterValue, definition) => definition.risk_level === filterValue,
      render: (riskLevel: string) => severityTag(riskLevel),
    },
    {
      title: 'Thẻ (Tags)',
      dataIndex: 'tags',
      width: 300,
      filters: tagFilters,
      filterSearch: true,
      onFilter: (filterValue, definition) => normalizeTags(definition.tags).includes(String(filterValue)),
      render: (tags: string[]) => <PlaybookTags tags={tags} />,
    },
  ], [tagFilters])

  const submit = async () => {
    if (!selectedDefinition || !caseId) return
    setSubmitting(true)
    try {
      const { data } = await client.post<{ dry_run?: boolean; job_status?: string }>('/playbooks/run/', {
        name: selectedDefinition.name,
        case: caseId,
        user_input: userInput,
        dry_run: dryRun,
      })
      if (data?.dry_run || data?.job_status === 'Simulated') {
        message.success('Đã tạo bản mô phỏng; mã Playbook và hành động bên ngoài không được thực thi')
      } else if (data?.job_status === 'Awaiting Approval') {
        message.warning('Playbook đã được gửi và đang chờ phê duyệt trước khi thực thi')
      } else {
        message.success('Đã gửi yêu cầu chạy Playbook')
      }
      onClose()
      onSubmitted?.()
    } catch (error) {
      message.error(apiErrorMessage(error, 'Không thể gửi yêu cầu chạy Playbook'))
    } finally {
      setSubmitting(false)
    }
  }

  const runDisabled = loading || Boolean(loadError) || !selectedDefinition || !caseId

  return (
    <Modal
      title={(
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10 }}>
          <ThunderboltOutlined style={{ color: token.colorPrimary }} />
          <span>Chạy Playbook</span>
        </span>
      )}
      open={open}
      onCancel={onClose}
      width="min(1280px, calc(100vw - 64px))"
      destroyOnHidden
      styles={{
        container: { background: token.colorBgContainer, border: `1px solid ${token.colorBorder}` },
        header: { background: token.colorBgContainer },
        body: { background: token.colorBgContainer },
        footer: { background: token.colorBgContainer },
      }}
      footer={[
        <Button key="cancel" onClick={onClose} disabled={submitting}>
          Hủy
        </Button>,
        <Button key="run" type="primary" icon={<ThunderboltOutlined />} loading={submitting} disabled={runDisabled} onClick={submit}>
          {dryRun ? 'Mô phỏng' : 'Chạy'}
        </Button>,
      ]}
    >
      <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 3fr) minmax(360px, 2fr)', gap: 20, minHeight: 600 }}>
        <div style={{ minWidth: 0 }}>
          {loadError && (
            <Alert
              type="error"
              showIcon
              title={loadError}
              style={{ marginBottom: 12 }}
              action={<Button size="small" icon={<ReloadOutlined />} onClick={loadDefinitions}>Thử lại</Button>}
            />
          )}
          <Table<PlaybookDefinition>
            size="small"
            rowKey="name"
            columns={columns}
            dataSource={definitions}
            loading={loading}
            pagination={false}
            rowSelection={{
              type: 'radio',
              selectedRowKeys: selectedName ? [selectedName] : [],
              onChange: (keys) => setSelectedName(String(keys[0] || '')),
            }}
            onRow={(definition) => ({
              onClick: () => setSelectedName(definition.name),
              style: { cursor: 'pointer' },
            })}
            locale={{ emptyText: loading ? <span /> : <Empty description="Không tìm thấy Playbook nào" /> }}
            scroll={{ y: 528 }}
          />
        </div>
        <div style={{ minWidth: 0, display: 'flex', flexDirection: 'column', gap: 16 }}>
          {selectedDefinition ? (
            <>
              <div>
                <Typography.Title level={5} style={{ marginTop: 0 }}>{selectedDefinition.name}</Typography.Title>
                <Space wrap>
                  {severityTag(selectedDefinition.risk_level)}
                  <PlaybookTags tags={selectedDefinition.tags} />
                </Space>
              </div>
              <Typography.Paragraph style={{ whiteSpace: 'pre-wrap', marginBottom: 0 }}>
                {selectedDefinition.description || 'Không có mô tả.'}
              </Typography.Paragraph>
              <Checkbox checked={dryRun} onChange={(event) => setDryRun(event.target.checked)} disabled={submitting}>
                Chạy thử an toàn (dry-run)
              </Checkbox>
              {dryRun && (
                <Alert
                  type="info"
                  showIcon
                  title="Chỉ tạo bản mô phỏng"
                  description="Mã Playbook không được gọi; hệ thống không thực hiện yêu cầu ra ngoài hoặc thay đổi dữ liệu."
                />
              )}
              {(selectedDefinition.risk_level === 'High' || selectedDefinition.risk_level === 'Critical') && (
                <Alert
                  type="warning"
                  showIcon
                  title={`Playbook mức rủi ro ${localizeChoiceLabel(selectedDefinition.risk_level)}`}
                  description={dryRun
                    ? 'Bản mô phỏng không cần phê duyệt vì không thực thi mã Playbook.'
                    : 'Khi gửi, tác vụ sẽ ở trạng thái Chờ phê duyệt cho tới khi được chuyên viên xét duyệt.'}
                />
              )}
              <div style={{ marginTop: 'auto' }}>
                <Typography.Text strong>Dữ liệu đầu vào (tùy chọn)</Typography.Text>
                <Input.TextArea
                  value={userInput}
                  onChange={(event) => setUserInput(event.target.value)}
                  placeholder="Tham số đầu vào tùy chọn cho Playbook này"
                  autoSize={{ minRows: 6, maxRows: 10 }}
                  disabled={submitting}
                  style={{ marginTop: 8 }}
                />
              </div>
            </>
          ) : (
            <Empty description={loading ? 'Đang tải danh sách Playbook' : 'Chọn một Playbook'} />
          )}
        </div>
      </div>
    </Modal>
  )
}

export default function CasePlaybookAction({ record, disabled, buttonStyle, refreshRecord }: CasePlaybookActionProps) {
  const [open, setOpen] = useState(false)
  const caseId = typeof record.id === 'string' || typeof record.id === 'number' ? String(record.id) : ''
  const actionDisabled = disabled || !caseId

  return (
    <>
      <Tooltip title="Chạy Playbook">
        <Button
          type="text"
          size="large"
          style={buttonStyle}
          icon={<ThunderboltOutlined />}
          disabled={actionDisabled}
          onClick={() => setOpen(true)}
        />
      </Tooltip>
      {open && (
        <CasePlaybookRunModal
          open={open}
          caseId={caseId}
          onClose={() => setOpen(false)}
          onSubmitted={refreshRecord}
        />
      )}
    </>
  )
}

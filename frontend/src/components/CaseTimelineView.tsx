import {useCallback, useEffect, useRef, useState} from 'react'
import {Alert, Button, Empty, Spin, Tag, Timeline, Typography} from 'antd'
import {HistoryOutlined, ReloadOutlined} from '@ant-design/icons'
import client from '../api/client'
import {formatDateTime} from '../utils/recordDisplay'

interface TimelineEvidence {
  label: string
  value: string
  resource?: string
  id?: string
}

interface CaseTimelineEvent {
  id: string
  occurred_at: string
  event_type: string
  title: string
  description: string
  actor: string
  source: {
    resource?: string
    id?: string
    label?: string
  }
  evidence: TimelineEvidence[]
}

interface CaseTimelineViewProps {
  caseId: string
  onOpenResource?: (resourceKey: string, rowId: string | number) => void
}

const EVENT_LABELS: Record<string, string> = {
  case_created: 'Case',
  alert: 'Cảnh báo',
  artifact: 'Chứng cứ',
  enrichment: 'Làm giàu',
  analysis: 'AI triage',
  playbook: 'Playbook',
  playbook_message: 'Playbook',
  approval: 'Phê duyệt',
  case_update: 'Cập nhật',
  comment: 'Ghi chú',
}

function errorMessage(error: unknown) {
  const detail = (error as {response?: {data?: {detail?: unknown}}}).response?.data?.detail
  return typeof detail === 'string' ? detail : 'Không thể tải dòng thời gian vụ việc'
}

export default function CaseTimelineView({caseId, onOpenResource}: CaseTimelineViewProps) {
  const [events, setEvents] = useState<CaseTimelineEvent[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const requestIdRef = useRef(0)

  const loadTimeline = useCallback(async () => {
    if (!caseId) return
    const requestId = requestIdRef.current + 1
    requestIdRef.current = requestId
    setLoading(true)
    setError('')
    try {
      const {data} = await client.get<CaseTimelineEvent[]>(
        `/cases/${encodeURIComponent(caseId)}/timeline/`,
      )
      if (requestId === requestIdRef.current) setEvents(data)
    } catch (loadError) {
      if (requestId !== requestIdRef.current) return
      setEvents([])
      setError(errorMessage(loadError))
    } finally {
      if (requestId === requestIdRef.current) setLoading(false)
    }
  }, [caseId])

  useEffect(() => {
    void loadTimeline()
    return () => {
      requestIdRef.current += 1
    }
  }, [loadTimeline])

  if (loading && events.length === 0) return <Spin style={{margin: 32}} />

  return (
    <div style={{height: '100%', overflowY: 'auto', padding: 20}}>
      {error && (
        <Alert
          type="error"
          showIcon
          title={error}
          style={{marginBottom: 16}}
          action={<Button size="small" icon={<ReloadOutlined />} onClick={() => void loadTimeline()}>Thử lại</Button>}
        />
      )}
      {!error && (
        <Button
          size="small"
          icon={<ReloadOutlined />}
          loading={loading}
          onClick={() => void loadTimeline()}
          style={{marginBottom: 16}}
        >
          Làm mới
        </Button>
      )}
      {events.length === 0 && !loading ? (
        <Empty description="Chưa có hoạt động hoặc chứng cứ cho vụ việc này" />
      ) : (
        <Timeline
          items={events.map((event) => ({
            key: event.id,
            dot: <HistoryOutlined />,
            children: (
              <div style={{display: 'flex', flexDirection: 'column', gap: 6}}>
                <div style={{display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 8}}>
                  <Typography.Text strong>{event.title}</Typography.Text>
                  <Tag>{EVENT_LABELS[event.event_type] || event.event_type}</Tag>
                  <Typography.Text type="secondary">{formatDateTime(event.occurred_at)}</Typography.Text>
                </div>
                {event.description && (
                  <Typography.Paragraph style={{marginBottom: 0, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere'}}>
                    {event.description}
                  </Typography.Paragraph>
                )}
                {event.actor && <Typography.Text type="secondary">Người thực hiện: {event.actor}</Typography.Text>}
                {event.evidence.length > 0 && (
                  <div style={{display: 'flex', flexWrap: 'wrap', gap: 8}}>
                    {event.evidence.filter((item) => item.value).map((item, index) => (
                      <Tag
                        key={`${event.id}-${item.label}-${index}`}
                        style={{whiteSpace: 'normal', overflowWrap: 'anywhere'}}
                      >
                        {item.label}: {item.value}
                      </Tag>
                    ))}
                  </div>
                )}
                {event.source.resource && event.source.id && (
                  <Button
                    type="link"
                    size="small"
                    style={{padding: 0, alignSelf: 'flex-start'}}
                    onClick={() => onOpenResource?.(event.source.resource!, event.source.id!)}
                  >
                    Mở nguồn {event.source.label || ''}
                  </Button>
                )}
              </div>
            ),
          }))}
        />
      )}
    </div>
  )
}

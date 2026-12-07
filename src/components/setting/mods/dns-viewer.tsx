import { RestartAltRounded } from '@mui/icons-material'
import {
  Alert,
  Box,
  Button,
  FormControl,
  List,
  ListItem,
  ListItemText,
  MenuItem,
  Select,
  styled,
  TextField,
  Typography,
} from '@mui/material'
import { useLockFn } from 'ahooks'
import * as yaml from 'js-yaml'
import type { Ref } from 'react'
import { useCallback, useEffect, useReducer, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'

import {
  BaseDialog,
  type DialogRef,
  MonacoEditor,
  Switch,
} from '@/components/base'
import { useClash } from '@/hooks/use-clash'
import { useProfiles } from '@/hooks/use-profiles'
import { useVerge } from '@/hooks/use-verge'
import {
  applyDnsConfig,
  getDnsConfigContent,
  saveDnsConfig,
  validateDnsConfig,
} from '@/services/cmds'
import { mutate } from '@/services/mutate'
import { showNotice } from '@/services/notice-service'
import { useThemeMode } from '@/services/states'
import type { MonacoEditorInstance } from '@/types/monaco'
import { MONACO_FONT_FAMILY } from '@/utils/font-family'

import { useSettingDialog } from '../settings-search-context'

const Item = styled(ListItem)(() => ({
  padding: '5px 2px',
  '& textarea': {
    lineHeight: 1.5,
    fontSize: 14,
    resize: 'vertical',
  },
}))

const MONACO_OPTIONS = {
  tabSize: 2,
  mouseWheelZoom: true,
  quickSuggestions: {
    strings: true,
    comments: true,
    other: true,
  },
  padding: {
    top: 33,
  },
  fontFamily: MONACO_FONT_FAMILY,
  fontLigatures: false,
  smoothScrolling: true,
} as const

type NameserverPolicy = Record<string, any>

function parseNameserverPolicy(str: string): NameserverPolicy {
  const result: NameserverPolicy = {}
  if (!str) return result

  const ruleRegex = /\s*([^=]+?)\s*=\s*([^,]+)(?:,|$)/g
  const matchs = [...str.matchAll(ruleRegex)]

  matchs.forEach((match) => {
    const [, domainsPart, serversPart] = match
    const domains = [domainsPart.trim()]
    const servers = serversPart.split(';').map((s) => s.trim())

    domains.forEach((domain) => {
      result[domain] = servers
    })
  })

  return result
}

function formatNameserverPolicy(policy: unknown): string {
  if (!policy || typeof policy !== 'object') return ''

  return Object.entries(policy as Record<string, unknown>)
    .map(([domain, servers]) => {
      const serversStr = Array.isArray(servers) ? servers.join(';') : servers
      return `${domain}=${serversStr}`
    })
    .join(', ')
}

function formatHosts(hosts: unknown): string {
  if (!hosts || typeof hosts !== 'object') return ''

  const result: string[] = []

  Object.entries(hosts as Record<string, unknown>).forEach(
    ([domain, value]) => {
      if (Array.isArray(value)) {
        const ipsStr = value.join(';')
        result.push(`${domain}=${ipsStr}`)
      } else {
        result.push(`${domain}=${value}`)
      }
    },
  )

  return result.join(', ')
}

function parseHosts(str: string): NameserverPolicy {
  const result: NameserverPolicy = {}
  if (!str) return result

  str.split(',').forEach((item) => {
    const parts = item.trim().split('=')
    if (parts.length < 2) return

    const domain = parts[0].trim()
    const valueStr = parts.slice(1).join('=').trim()

    if (valueStr.includes(';')) {
      result[domain] = valueStr
        .split(';')
        .map((s) => s.trim())
        .filter(Boolean)
    } else {
      result[domain] = valueStr
    }
  })

  return result
}

function parseList(str: string): string[] {
  if (!str?.trim()) return []
  return str
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean)
}

const DEFAULT_DNS_CONFIG = {
  enable: true,
  'enhanced-mode': 'fake-ip' as 'fake-ip' | 'redir-host',
  'fake-ip-range': '198.18.0.1/16',
  ipv6: true,
  'fake-ip-filter': [
    '*.lan',
    '*.local',
    '*.arpa',
    'time.*.com',
    'ntp.*.com',
    'time.*.com',
    '+.market.xiaomi.com',
    'localhost.ptlogin2.qq.com',
    '*.msftncsi.com',
    'www.msftconnecttest.com',
  ],
  nameserver: [
    '8.8.8.8',
    'https://doh.pub/dns-query',
    'https://dns.alidns.com/dns-query',
  ],
  'nameserver-policy': {},
}

type DnsFormValues = {
  enable: boolean
  enhancedMode: 'fake-ip' | 'redir-host'
  fakeIpRange: string
  ipv6: boolean
  fakeIpFilter: string
  nameserver: string
  nameserverPolicy: string
  hosts: string
}

const DEFAULT_FORM_VALUES: DnsFormValues = {
  enable: DEFAULT_DNS_CONFIG.enable,
  enhancedMode: DEFAULT_DNS_CONFIG['enhanced-mode'],
  fakeIpRange: DEFAULT_DNS_CONFIG['fake-ip-range'],
  ipv6: DEFAULT_DNS_CONFIG.ipv6,
  fakeIpFilter: DEFAULT_DNS_CONFIG['fake-ip-filter'].join(', '),
  nameserver: DEFAULT_DNS_CONFIG.nameserver.join(', '),
  nameserverPolicy: '',
  hosts: '',
}

function buildDnsConfig(values: DnsFormValues) {
  return {
    enable: values.enable,
    'enhanced-mode': values.enhancedMode,
    'fake-ip-range': values.fakeIpRange,
    ipv6: values.ipv6,
    'fake-ip-filter': parseList(values.fakeIpFilter),
    nameserver: parseList(values.nameserver),
    'nameserver-policy': parseNameserverPolicy(values.nameserverPolicy),
  }
}

function buildDnsYaml(values: DnsFormValues) {
  const config: Record<string, any> = {
    dns: buildDnsConfig(values),
    hosts: parseHosts(values.hosts),
  }

  return yaml.dump(config, { forceQuotes: true })
}

export function DnsViewer({ ref }: { ref?: Ref<DialogRef> }) {
  const { t } = useTranslation()
  const { mutateClash } = useClash()
  const { verge } = useVerge()
  const { current: currentProfile } = useProfiles()
  const dnsEnabled = currentProfile
    ? (verge?.profile_dns_settings?.[currentProfile.uid!]?.enabled ??
      verge?.enable_dns_settings ??
      false)
    : false
  const themeMode = useThemeMode()

  const [open, setOpen] = useState(false)
  const [initializing, setInitializing] = useState(false)
  const [visualization, setVisualization] = useState(true)
  const editorRef = useRef<MonacoEditorInstance | null>(null)
  const [values, setValues] = useState<DnsFormValues>(DEFAULT_FORM_VALUES)

  // Prevent YAML-to-form sync before configuration loads.
  const [yamlContent, setYamlContent] = useReducer(
    (_: string, next: string) => next,
    '{ isInitValue: true }',
  )

  const updateValuesFromConfig = useCallback((config: any) => {
    if (!config) return undefined

    const dnsConfig = config.dns || {}
    const hostsConfig = config.hosts || dnsConfig.hosts || {}

    const enhancedMode =
      dnsConfig['enhanced-mode'] || DEFAULT_DNS_CONFIG['enhanced-mode']
    const validEnhancedMode =
      enhancedMode === 'fake-ip' || enhancedMode === 'redir-host'
        ? enhancedMode
        : DEFAULT_DNS_CONFIG['enhanced-mode']

    const next: DnsFormValues = {
      enable: dnsConfig.enable ?? DEFAULT_DNS_CONFIG.enable,
      enhancedMode: validEnhancedMode,
      fakeIpRange:
        dnsConfig['fake-ip-range'] ?? DEFAULT_DNS_CONFIG['fake-ip-range'],
      ipv6: dnsConfig.ipv6 ?? DEFAULT_DNS_CONFIG.ipv6,
      fakeIpFilter:
        dnsConfig['fake-ip-filter']?.join(', ') ??
        DEFAULT_DNS_CONFIG['fake-ip-filter'].join(', '),
      nameserver:
        dnsConfig.nameserver?.join(', ') ??
        DEFAULT_DNS_CONFIG.nameserver.join(', '),
      nameserverPolicy:
        formatNameserverPolicy(dnsConfig['nameserver-policy']) || '',
      hosts: formatHosts(hostsConfig) || '',
    }
    setValues(next)
    return next
  }, [])

  const resetToDefaults = useCallback(() => {
    setValues(DEFAULT_FORM_VALUES)
    setYamlContent(buildDnsYaml(DEFAULT_FORM_VALUES))
  }, [])

  const updateValuesFromYaml = useCallback(() => {
    try {
      const parsedYaml = yaml.load(yamlContent) as any
      if (!parsedYaml || parsedYaml.isInitValue) return

      updateValuesFromConfig(parsedYaml)
    } catch {
      showNotice.error('settings.modals.dns.errors.invalidYaml')
    }
  }, [yamlContent, updateValuesFromConfig])

  useEffect(() => {
    return () => {
      editorRef.current?.dispose()
      editorRef.current = null
    }
  }, [])

  const initDnsConfig = useCallback(async () => {
    setInitializing(true)
    try {
      const dnsConfig = await getDnsConfigContent()

      if (dnsConfig !== null) {
        const config = yaml.load(dnsConfig) as any

        const loaded = updateValuesFromConfig(config)
        setYamlContent(loaded ? buildDnsYaml(loaded) : dnsConfig)
      } else {
        resetToDefaults()
      }
    } catch (err) {
      console.error('Failed to initialize DNS config', err)
      resetToDefaults()
    } finally {
      setInitializing(false)
    }
  }, [resetToDefaults, updateValuesFromConfig])

  useSettingDialog(ref, 'dns-viewer', open, () => ({
    open: () => {
      setOpen(true)
      void initDnsConfig()
    },
    close: () => setOpen(false),
  }))

  const onSave = useLockFn(async () => {
    try {
      let config: Record<string, any>

      if (visualization) {
        config = {
          dns: buildDnsConfig(values),
          hosts: parseHosts(values.hosts),
        }
      } else {
        const parsedConfig = yaml.load(yamlContent)
        if (typeof parsedConfig !== 'object' || parsedConfig === null) {
          throw new Error(t('settings.modals.dns.errors.invalid'))
        }
        config = parsedConfig as Record<string, any>
      }

      await mutate(() => saveDnsConfig(config), {
        id: 'save-dns-config',
        errorNotice: false,
      })

      const validation = await validateDnsConfig()

      if (validation.status !== 'valid') {
        const errorMsg =
          validation.status === 'invalid'
            ? validation.message
            : 'Configuration validation skipped'
        let cleanErrorMsg = errorMsg

        if (errorMsg.includes('level=error')) {
          const errorLines = errorMsg
            .split('\n')
            .filter(
              (line) =>
                line.includes('level=error') ||
                line.includes('level=fatal') ||
                line.includes('failed'),
            )

          if (errorLines.length > 0) {
            cleanErrorMsg = errorLines
              .map((line) => {
                const msgMatch = line.match(/msg="([^"]+)"/)
                return msgMatch ? msgMatch[1] : line
              })
              .join(', ')
          }
        }

        showNotice.error(
          'settings.modals.dns.messages.configError',
          cleanErrorMsg,
        )
        return
      }

      if (dnsEnabled) {
        await mutate(() => applyDnsConfig(true), {
          id: 'apply-dns-config',
          errorNotice: false,
        })
        mutateClash()
      }

      setOpen(false)
      showNotice.success('settings.modals.dns.messages.saved')
    } catch (err) {
      showNotice.error('settings.modals.dns.messages.configError', err)
    }
  })

  const handleYamlChange = useCallback((value?: string) => {
    setYamlContent(value || '')
  }, [])

  const handleEditorMount = useCallback(
    (editorInstance: MonacoEditorInstance) => {
      editorRef.current = editorInstance
      editorInstance.updateOptions({
        minimap: {
          enabled: document.documentElement.clientWidth >= 1500,
        },
      })
    },
    [],
  )

  const handleChange = (field: string) => (event: any) => {
    const value =
      event.target.type === 'checkbox'
        ? event.target.checked
        : event.target.value

    setValues((prev) => ({
      ...prev,
      [field]: value,
    }))
  }

  return (
    <BaseDialog
      open={open}
      disableEnforceFocus={!visualization}
      title={
        <Box
          sx={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
          }}
        >
          {t('settings.modals.dns.dialog.title')}
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <Button
              data-setting-target="dns-viewer-reset"
              variant="outlined"
              size="small"
              color="warning"
              startIcon={<RestartAltRounded />}
              onClick={resetToDefaults}
            >
              {t('shared.actions.resetToDefault')}
            </Button>
            <Button
              variant="contained"
              size="small"
              data-setting-target="dns-mode"
              onClick={() => {
                if (visualization) {
                  setYamlContent(buildDnsYaml(values))
                } else {
                  updateValuesFromYaml()
                }
                setVisualization(!visualization)
              }}
            >
              {visualization
                ? t('shared.editorModes.advanced')
                : t('shared.editorModes.visualization')}
            </Button>
          </Box>
        </Box>
      }
      contentSx={{
        width: 550,
        overflow: 'auto',
        ...(visualization
          ? {}
          : { padding: '0 24px', display: 'flex', flexDirection: 'column' }),
      }}
      okBtn={t('shared.actions.save')}
      cancelBtn={t('shared.actions.cancel')}
      onClose={() => setOpen(false)}
      onCancel={() => setOpen(false)}
      onOk={onSave}
    >
      <span
        data-settings-dialog="dns-viewer"
        data-search-ready={!initializing}
      />
      {initializing && (
        <Typography role="status" data-settings-loading tabIndex={-1}>
          {t('shared.statuses.loading')}
        </Typography>
      )}
      <Alert severity="info" sx={{ mb: 2 }}>
        {t('settings.modals.dns.dialog.profileScope')}
      </Alert>
      <Typography
        variant="body2"
        color="warning.main"
        sx={{ mb: 2, mt: 0, fontStyle: 'italic' }}
      >
        {t('settings.modals.dns.dialog.warning')}
      </Typography>

      {visualization ? (
        <List>
          <Typography
            variant="subtitle1"
            sx={{ mt: 1, mb: 1, fontWeight: 'bold' }}
          >
            {t('settings.modals.dns.sections.general')}
          </Typography>

          <Item data-setting-target="settings.modals.dns.fields.enable">
            <ListItemText primary={t('settings.modals.dns.fields.enable')} />
            <Switch
              edge="end"
              checked={values.enable}
              onChange={handleChange('enable')}
            />
          </Item>

          <Item data-setting-target="settings.modals.dns.fields.enhancedMode">
            <ListItemText
              primary={t('settings.modals.dns.fields.enhancedMode')}
            />
            <FormControl size="small" sx={{ width: 150 }}>
              <Select
                value={values.enhancedMode}
                onChange={handleChange('enhancedMode')}
              >
                <MenuItem value="fake-ip">fake-ip</MenuItem>
                <MenuItem value="redir-host">redir-host</MenuItem>
              </Select>
            </FormControl>
          </Item>

          <Item data-setting-target="settings.modals.dns.fields.fakeIpRange">
            <ListItemText
              primary={t('settings.modals.dns.fields.fakeIpRange')}
            />
            <TextField
              size="small"
              autoComplete="off"
              spellCheck="false"
              value={values.fakeIpRange}
              onChange={handleChange('fakeIpRange')}
              placeholder="198.18.0.1/16"
              sx={{ width: 150 }}
            />
          </Item>

          <Item data-setting-target="settings.modals.dns.fields.ipv6.label">
            <ListItemText
              primary={t('settings.modals.dns.fields.ipv6.label')}
              secondary={t('settings.modals.dns.fields.ipv6.description')}
            />
            <Switch
              edge="end"
              checked={values.ipv6}
              onChange={handleChange('ipv6')}
            />
          </Item>

          <Item
            data-setting-target="settings.modals.dns.fields.nameserver.label"
            sx={{ flexDirection: 'column', alignItems: 'flex-start' }}
          >
            <ListItemText
              primary={t('settings.modals.dns.fields.nameserver.label')}
              secondary={t('settings.modals.dns.fields.nameserver.description')}
            />
            <TextField
              fullWidth
              multiline
              minRows={2}
              maxRows={4}
              size="small"
              spellCheck="false"
              value={values.nameserver}
              onChange={handleChange('nameserver')}
              placeholder="8.8.8.8, https://doh.pub/dns-query, https://dns.alidns.com/dns-query"
            />
          </Item>

          <Item
            data-setting-target="settings.modals.dns.fields.fakeIpFilter.label"
            sx={{ flexDirection: 'column', alignItems: 'flex-start' }}
          >
            <ListItemText
              primary={t('settings.modals.dns.fields.fakeIpFilter.label')}
              secondary={t(
                'settings.modals.dns.fields.fakeIpFilter.description',
              )}
            />
            <TextField
              fullWidth
              multiline
              minRows={2}
              maxRows={4}
              size="small"
              spellCheck="false"
              value={values.fakeIpFilter}
              onChange={handleChange('fakeIpFilter')}
              placeholder="*.lan, *.local, localhost.ptlogin2.qq.com"
            />
          </Item>

          <Item
            data-setting-target="settings.modals.dns.fields.nameserverPolicy.label"
            sx={{ flexDirection: 'column', alignItems: 'flex-start' }}
          >
            <ListItemText
              primary={t('settings.modals.dns.fields.nameserverPolicy.label')}
              secondary={t(
                'settings.modals.dns.fields.nameserverPolicy.description',
              )}
            />
            <TextField
              fullWidth
              multiline
              minRows={2}
              maxRows={4}
              size="small"
              spellCheck="false"
              value={values.nameserverPolicy}
              onChange={handleChange('nameserverPolicy')}
              placeholder="+.arpa=10.0.0.1, rule-set:cn=https://doh.pub/dns-query;https://dns.alidns.com/dns-query"
            />
          </Item>

          <Typography
            variant="subtitle1"
            sx={{ mt: 3, mb: 0, fontWeight: 'bold' }}
          >
            {t('settings.modals.dns.sections.hosts')}
          </Typography>

          <Item
            data-setting-target="settings.modals.dns.fields.hosts.label"
            sx={{ flexDirection: 'column', alignItems: 'flex-start' }}
          >
            <ListItemText
              primary={t('settings.modals.dns.fields.hosts.label')}
              secondary={t('settings.modals.dns.fields.hosts.description')}
            />
            <TextField
              fullWidth
              multiline
              minRows={2}
              maxRows={4}
              size="small"
              spellCheck="false"
              value={values.hosts}
              onChange={handleChange('hosts')}
              placeholder="*.clash.dev=127.0.0.1, alpha.clash.dev=::1, test.com=1.1.1.1;2.2.2.2, baidu.com=google.com"
            />
          </Item>
        </List>
      ) : (
        <MonacoEditor
          height="100vh"
          language="yaml"
          value={yamlContent}
          theme={themeMode === 'light' ? 'light' : 'vs-dark'}
          className="flex-grow"
          onMount={handleEditorMount}
          options={MONACO_OPTIONS}
          onChange={handleYamlChange}
        />
      )}
    </BaseDialog>
  )
}

import {
  Box,
  Button,
  List,
  ListItem,
  ListItemText,
  TextField,
  Typography,
} from '@mui/material'
import { useLockFn } from 'ahooks'
import type { Ref } from 'react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'

import {
  BaseDialog,
  BaseSplitChipEditor,
  DialogRef,
  Switch,
} from '@/components/base'
import { useClash } from '@/hooks/use-clash'
import { enhanceProfiles } from '@/services/cmds'
import { mutate } from '@/services/mutate'
import { showNotice } from '@/services/notice-service'
import getSystem from '@/utils/get-system'
import { areValidIpCidrs } from '@/utils/network'

import { useSettingDialog } from '../settings-search-context'

const OS = getSystem()

interface TunFormValues {
  device: string
  gateway: string
  gateway6: string
  routeAddress: string
  autoRoute: boolean
  autoDetectInterface: boolean
  strictRoute: boolean
  mtu?: number
}

const splitAddresses = (value: string) =>
  value
    .split(/[,\n;\r]+/)
    .map((item) => item.trim())
    .filter(Boolean)

const defaultTun = (): TunFormValues => ({
  device: '',
  gateway: '',
  gateway6: '',
  routeAddress: '',
  autoRoute: true,
  autoDetectInterface: true,
  strictRoute: false,
  mtu: 1500,
})

const toTunConfig = (values: TunFormValues): IConfigData['tun'] => {
  const gateway = [values.gateway.trim(), values.gateway6.trim()].filter(
    Boolean,
  )
  const routeAddress = splitAddresses(values.routeAddress)

  return {
    device: values.device,
    'auto-route': values.autoRoute,
    'auto-detect-interface': values.autoDetectInterface,
    'strict-route': values.strictRoute,
    mtu: values.mtu ?? 1500,
    ...(gateway.length > 0 ? { gateway } : {}),
    ...(routeAddress.length > 0 ? { 'route-address': routeAddress } : {}),
  }
}

export function TunViewer({ ref }: { ref?: Ref<DialogRef> }) {
  const { t } = useTranslation()
  const { clash, mutateClash, patchClash } = useClash()

  const [open, setOpen] = useState(false)
  const [values, setValues] = useState(defaultTun)

  const gatewayV4Error =
    values.gateway.trim() !== '' && !areValidIpCidrs([values.gateway.trim()])
  const gatewayV6Error =
    values.gateway6.trim() !== '' && !areValidIpCidrs([values.gateway6.trim()])
  const routeAddresses = splitAddresses(values.routeAddress)
  const routeAddressError =
    routeAddresses.length > 0 && !areValidIpCidrs(routeAddresses)

  useSettingDialog(ref, 'tun-viewer', open, () => ({
    open: () => {
      const gateway = clash?.tun.gateway ?? []
      setOpen(true)
      setValues({
        device: clash?.tun.device ?? '',
        gateway: gateway.find((address) => !address.includes(':')) ?? '',
        gateway6: gateway.find((address) => address.includes(':')) ?? '',
        routeAddress: (clash?.tun['route-address'] ?? []).join(', '),
        autoRoute: clash?.tun['auto-route'] ?? true,
        autoDetectInterface: clash?.tun['auto-detect-interface'] ?? true,
        strictRoute: clash?.tun['strict-route'] ?? false,
        mtu: clash?.tun.mtu ?? 1500,
      })
    },
    close: () => setOpen(false),
  }))

  const onSave = useLockFn(async () => {
    if (gatewayV4Error || gatewayV6Error) {
      showNotice.error('settings.modals.tun.messages.invalidGateway')
      return
    }
    if (routeAddressError) {
      showNotice.error('settings.modals.tun.messages.invalidRouteAddress')
      return
    }

    try {
      const tun = toTunConfig(values)
      await patchClash({ tun })
      await mutateClash((old) => ({ ...old!, tun }), false)
      setOpen(false)
      showNotice.success('settings.modals.tun.messages.applied')
      void mutate(() => enhanceProfiles(), {
        id: 'enhance-profiles',
        errorNotice: false,
      }).catch((err: any) => {
        showNotice.error(err)
      })
    } catch (err: any) {
      showNotice.error(err)
    }
  })

  return (
    <BaseDialog
      open={open}
      title={
        <Box sx={{ display: 'flex', justifyContent: 'space-between', gap: 1 }}>
          <Typography variant="h6">{t('settings.modals.tun.title')}</Typography>
          <Button
            data-setting-target="tun-viewer-reset"
            variant="outlined"
            size="small"
            onClick={async () => {
              const next = defaultTun()
              const tun = toTunConfig(next)
              setValues(next)
              await patchClash({ tun })
              await mutateClash((old) => ({ ...old!, tun }), false)
            }}
          >
            {t('shared.actions.resetToDefault')}
          </Button>
        </Box>
      }
      contentSx={{ width: 500 }}
      okBtn={t('shared.actions.save')}
      cancelBtn={t('shared.actions.cancel')}
      onClose={() => setOpen(false)}
      onCancel={() => setOpen(false)}
      onOk={onSave}
    >
      <span data-settings-dialog="tun-viewer" />
      <List>
        <ListItem
          data-setting-target="settings.modals.tun.fields.device"
          sx={{ padding: '5px 2px' }}
        >
          <ListItemText primary={t('settings.modals.tun.fields.device')} />
          <TextField
            autoComplete="new-password"
            size="small"
            autoCorrect="off"
            autoCapitalize="off"
            spellCheck="false"
            sx={{ width: 250 }}
            value={values.device}
            placeholder={OS === 'macos' ? 'utun10' : 'Xray'}
            onChange={(e) =>
              setValues((v) => ({ ...v, device: e.target.value }))
            }
          />
        </ListItem>

        <ListItem
          data-setting-target="settings.modals.tun.fields.gateway"
          sx={{ padding: '5px 2px' }}
        >
          <ListItemText
            primary={t('settings.modals.tun.fields.gateway')}
            secondary={t('settings.modals.tun.tooltips.gateway')}
          />
          <TextField
            autoComplete="off"
            size="small"
            spellCheck="false"
            sx={{ width: 200 }}
            value={values.gateway}
            placeholder="10.0.0.1/16"
            error={gatewayV4Error}
            onChange={(e) =>
              setValues((v) => ({ ...v, gateway: e.target.value }))
            }
          />
        </ListItem>

        <ListItem
          data-setting-target="settings.modals.tun.fields.gateway6"
          sx={{ padding: '5px 2px' }}
        >
          <ListItemText primary={t('settings.modals.tun.fields.gateway6')} />
          <TextField
            autoComplete="off"
            size="small"
            spellCheck="false"
            sx={{ width: 200 }}
            value={values.gateway6}
            placeholder="fc00::1/64"
            error={gatewayV6Error}
            onChange={(e) =>
              setValues((v) => ({ ...v, gateway6: e.target.value }))
            }
          />
        </ListItem>

        <ListItem
          data-setting-target="settings.modals.tun.fields.autoRoute"
          sx={{ padding: '5px 2px' }}
        >
          <ListItemText primary={t('settings.modals.tun.fields.autoRoute')} />
          <Switch
            edge="end"
            checked={values.autoRoute}
            onChange={(_, checked) =>
              setValues((v) => ({ ...v, autoRoute: checked }))
            }
          />
        </ListItem>

        <BaseSplitChipEditor
          value={values.routeAddress}
          placeholder="0.0.0.0/0, ::/0"
          ariaLabel={t('settings.modals.tun.fields.routeAddress')}
          error={routeAddressError}
          helperText={t('settings.modals.tun.tooltips.routeAddress')}
          onChange={(nextValue) =>
            setValues((v) => ({ ...v, routeAddress: nextValue }))
          }
          renderHeader={(modeToggle) => (
            <ListItem
              data-setting-target="settings.modals.tun.fields.routeAddress"
              sx={{ padding: '5px 2px' }}
            >
              <ListItemText
                primary={t('settings.modals.tun.fields.routeAddress')}
              />
              {modeToggle ? (
                <Box sx={{ marginLeft: 'auto' }}>{modeToggle}</Box>
              ) : null}
            </ListItem>
          )}
        />

        <ListItem
          data-setting-target="settings.modals.tun.fields.strictRoute"
          sx={{ padding: '5px 2px' }}
        >
          <ListItemText primary={t('settings.modals.tun.fields.strictRoute')} />
          <Switch
            edge="end"
            checked={values.strictRoute}
            onChange={(_, checked) =>
              setValues((v) => ({ ...v, strictRoute: checked }))
            }
          />
        </ListItem>

        <ListItem
          data-setting-target="settings.modals.tun.fields.autoDetectInterface"
          sx={{ padding: '5px 2px' }}
        >
          <ListItemText
            primary={t('settings.modals.tun.fields.autoDetectInterface')}
          />
          <Switch
            edge="end"
            checked={values.autoDetectInterface}
            onChange={(_, checked) =>
              setValues((v) => ({ ...v, autoDetectInterface: checked }))
            }
          />
        </ListItem>

        <ListItem
          data-setting-target="settings.modals.tun.fields.mtu"
          sx={{ padding: '5px 2px' }}
        >
          <ListItemText primary={t('settings.modals.tun.fields.mtu')} />
          <TextField
            autoComplete="new-password"
            size="small"
            type="number"
            autoCorrect="off"
            autoCapitalize="off"
            spellCheck="false"
            sx={{ width: 250 }}
            value={values.mtu ?? ''}
            placeholder="1500"
            onChange={(e) => {
              const next = Number.parseInt(e.target.value, 10)
              setValues((v) => ({
                ...v,
                mtu: Number.isNaN(next) ? undefined : next,
              }))
            }}
          />
        </ListItem>
      </List>
    </BaseDialog>
  )
}

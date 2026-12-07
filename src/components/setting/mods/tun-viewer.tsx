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

import { BaseDialog, DialogRef, Switch } from '@/components/base'
import { useClash } from '@/hooks/use-clash'
import { enhanceProfiles } from '@/services/cmds'
import { mutate } from '@/services/mutate'
import { showNotice } from '@/services/notice-service'
import getSystem from '@/utils/get-system'

import { useSettingDialog } from '../settings-search-context'

const OS = getSystem()

const defaultTun = (): IConfigData['tun'] => ({
  device: '',
  'auto-route': true,
  'auto-detect-interface': true,
  'strict-route': false,
  mtu: 1500,
})

export function TunViewer({ ref }: { ref?: Ref<DialogRef> }) {
  const { t } = useTranslation()
  const { clash, mutateClash, patchClash } = useClash()

  const [open, setOpen] = useState(false)
  const [values, setValues] = useState(defaultTun)

  useSettingDialog(ref, 'tun-viewer', open, () => ({
    open: () => {
      setOpen(true)
      const device = clash?.tun.device ?? ''
      setValues({
        device,
        'auto-route': clash?.tun['auto-route'] ?? true,
        'auto-detect-interface': clash?.tun['auto-detect-interface'] ?? true,
        'strict-route': clash?.tun['strict-route'] ?? false,
        mtu: clash?.tun.mtu ?? 1500,
      })
    },
    close: () => setOpen(false),
  }))

  const onSave = useLockFn(async () => {
    try {
      const tun: IConfigData['tun'] = {
        device: values.device,
        'auto-route': values['auto-route'],
        'auto-detect-interface': values['auto-detect-interface'],
        'strict-route': values['strict-route'],
        mtu: values.mtu ?? 1500,
      }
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
              const tun = defaultTun()
              setValues(tun)
              await patchClash({ tun })
              await mutateClash((old) => ({ ...old!, tun }), false)
            }}
          >
            {t('shared.actions.resetToDefault')}
          </Button>
        </Box>
      }
      contentSx={{ width: 450 }}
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
          data-setting-target="settings.modals.tun.fields.autoRoute"
          sx={{ padding: '5px 2px' }}
        >
          <ListItemText primary={t('settings.modals.tun.fields.autoRoute')} />
          <Switch
            edge="end"
            checked={values['auto-route']}
            onChange={(_, checked) =>
              setValues((v) => ({ ...v, 'auto-route': checked }))
            }
          />
        </ListItem>

        <ListItem
          data-setting-target="settings.modals.tun.fields.strictRoute"
          sx={{ padding: '5px 2px' }}
        >
          <ListItemText primary={t('settings.modals.tun.fields.strictRoute')} />
          <Switch
            edge="end"
            checked={values['strict-route']}
            onChange={(_, checked) =>
              setValues((v) => ({ ...v, 'strict-route': checked }))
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
            checked={values['auto-detect-interface']}
            onChange={(_, checked) =>
              setValues((v) => ({ ...v, 'auto-detect-interface': checked }))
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

import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import type { ClusterApiNode } from '@/types/panel-cluster'
import { toast } from 'sonner'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { egressLockPatch, nodeEditError } from './node-edit'
import { CLUSTER_NODES_KEY, updateClusterNode } from './queries'

/** macOS 节点的整机出网锁：pf 只放行槽位绑定的上游代理与 SSH，其余出站一律拒绝。 */
export function EgressLockConfig({ node }: { node: ClusterApiNode }) {
  const qc = useQueryClient()
  const [confirming, setConfirming] = useState(false)
  const locked = node.egress_lock === true
  const toggle = useMutation({
    mutationFn: (enabled: boolean) =>
      updateClusterNode(node.id, egressLockPatch(node, enabled)),
    onSuccess: (saved) => {
      qc.setQueryData<ClusterApiNode[]>(CLUSTER_NODES_KEY, (nodes) =>
        nodes?.map((n) => (n.id === saved.id ? saved : n))
      )
      toast.success(saved.egress_lock ? '整机出网锁已开启' : '整机出网锁已关闭')
      setConfirming(false)
    },
    onError: (err) => {
      toast.error(nodeEditError(err))
      setConfirming(false)
    },
    onSettled: () => qc.invalidateQueries({ queryKey: CLUSTER_NODES_KEY }),
  })
  if (node.platform !== 'darwin') return null
  const ready = node.link.state === 'ready'
  return (
    <section className='space-y-3 border-t pt-4'>
      <div className='flex items-baseline justify-between gap-2'>
        <h3 className='text-sm font-medium'>整机出网锁</h3>
        <span className='text-xs text-muted-foreground'>
          {locked ? '已开启' : '未开启'}
        </span>
      </div>
      <p className='text-xs text-muted-foreground'>
        用 macOS pf 锁住整台
        Mac（所有用户、所有程序）的出站流量，只放行槽位绑定的 SOCKS5 / HTTP
        上游代理和 SSH 回包；DNS、NTP、系统更新等一律不通。
        开启前所有槽位都要绑定代理，节点需要 root 或免密
        sudo。锁定后控制面会新建一条 SSH 连接确认能连上，否则自动撤销；Mac
        重启后由 launchd 守护任务重新加载规则。
      </p>
      <div className='flex gap-2'>
        {locked ? (
          <Button
            size='sm'
            variant='outline'
            disabled={!ready}
            loading={toggle.isPending}
            onClick={() => toggle.mutate(false)}
          >
            关闭出网锁
          </Button>
        ) : (
          <Button
            size='sm'
            variant='outline'
            disabled={!ready || toggle.isPending}
            onClick={() => setConfirming(true)}
          >
            开启出网锁
          </Button>
        )}
      </div>
      {!ready ? (
        <p className='text-xs text-muted-foreground'>
          节点未连接，暂不能切换出网锁。
        </p>
      ) : null}
      <AlertDialog
        open={confirming}
        onOpenChange={(open) => {
          if (!toggle.isPending) setConfirming(open)
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>锁定整台 Mac 的出网？</AlertDialogTitle>
            <AlertDialogDescription>
              这台 Mac
              上的所有用户和程序都只能连到槽位的上游代理，浏览器、DNS、NTP、 App
              Store 和系统更新都会断开。需要恢复时在这里关闭，或在 Mac 上执行
              <code className='mx-1 font-mono'>sudo pfctl -f /etc/pf.conf</code>
              并删除守护任务。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={toggle.isPending}>
              取消
            </AlertDialogCancel>
            <AlertDialogAction
              disabled={toggle.isPending}
              onClick={(event) => {
                event.preventDefault()
                toggle.mutate(true)
              }}
            >
              {toggle.isPending ? '锁定中…' : '确认锁定'}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  )
}

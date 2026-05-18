<script setup lang="ts">
import { ref, onMounted, onUnmounted, h } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { useMessage, useDialog } from 'naive-ui'

interface SyscallLog {
  id: number
  timestamp: string
  pid: number
  process_name: string
  syscall_type: string
  path?: string
  ip?: string
  port?: number
  is_blocked: boolean
}

interface ChartData {
  time: string
  openat: number
  write: number
  connect: number
  blocked: number
}

interface FileRule {
  id: number
  pattern: string
  enabled: boolean
}

interface IpRule {
  id: number
  ip: string
  netmask: number
  enabled: boolean
}

const isMonitoring = ref(false)
const logs = ref<SyscallLog[]>([])
const blockedLogs = ref<SyscallLog[]>([])
const chartData = ref<ChartData[]>([])
const fileRules = ref<FileRule[]>([])
const ipRules = ref<IpRule[]>([])
const blockingEnabled = ref(true)
const activeTab = ref('monitor')

const message = useMessage()
const dialog = useDialog()

const newFilePattern = ref('')
const newIp = ref('')

const chartOption = ref({
  title: { text: '系统调用实时监控' },
  tooltip: { trigger: 'axis' },
  legend: { data: ['openat', 'write', 'connect', '已拦截'] },
  xAxis: { type: 'category', data: [] },
  yAxis: { type: 'value' },
  series: [
    { name: 'openat', type: 'line', data: [], smooth: true },
    { name: 'write', type: 'line', data: [], smooth: true },
    { name: 'connect', type: 'line', data: [], smooth: true },
    { name: '已拦截', type: 'line', data: [], smooth: true, itemStyle: { color: '#ff4d4f' } },
  ],
})

function updateChart(data: ChartData) {
  chartData.value.push(data)
  if (chartData.value.length > 20) {
    chartData.value.shift()
  }
  chartOption.value.xAxis.data = chartData.value.map(d => d.time)
  chartOption.value.series[0].data = chartData.value.map(d => d.openat)
  chartOption.value.series[1].data = chartData.value.map(d => d.write)
  chartOption.value.series[2].data = chartData.value.map(d => d.connect)
  chartOption.value.series[3].data = chartData.value.map(d => d.blocked)
}

async function toggleMonitoring() {
  try {
    if (isMonitoring.value) {
      await invoke('stop_monitoring')
      message.info('监控已停止')
    } else {
      await invoke('start_monitoring')
      message.success('监控已启动')
    }
    isMonitoring.value = !isMonitoring.value
  } catch (error) {
    message.error(`操作失败: ${error}`)
  }
}

async function loadRules() {
  try {
    const result = await invoke<[FileRule[], IpRule[], boolean]>('list_rules')
    fileRules.value = result[0]
    ipRules.value = result[1]
    blockingEnabled.value = result[2]
  } catch (error) {
    message.error(`加载规则失败: ${error}`)
  }
}

async function addFileRule() {
  if (!newFilePattern.value.trim()) {
    message.warning('请输入文件路径模式')
    return
  }
  try {
    await invoke('add_file_rule', { pattern: newFilePattern.value })
    newFilePattern.value = ''
    await loadRules()
    message.success('文件规则已添加')
  } catch (error) {
    message.error(`添加规则失败: ${error}`)
  }
}

async function removeFileRule(id: number) {
  try {
    await invoke('remove_file_rule', { id })
    await loadRules()
    message.success('文件规则已删除')
  } catch (error) {
    message.error(`删除规则失败: ${error}`)
  }
}

async function addIpRule() {
  if (!newIp.value.trim()) {
    message.warning('请输入IP地址')
    return
  }
  try {
    await invoke('add_ip_rule', { ip: newIp.value, netmask: 32 })
    newIp.value = ''
    await loadRules()
    message.success('IP规则已添加')
  } catch (error) {
    message.error(`添加规则失败: ${error}`)
  }
}

async function removeIpRule(id: number) {
  try {
    await invoke('remove_ip_rule', { id })
    await loadRules()
    message.success('IP规则已删除')
  } catch (error) {
    message.error(`删除规则失败: ${error}`)
  }
}

async function toggleBlocking() {
  try {
    await invoke('enable_blocking', { enabled: !blockingEnabled.value })
    blockingEnabled.value = !blockingEnabled.value
    message.success(blockingEnabled.value ? '拦截已启用' : '拦截已禁用')
  } catch (error) {
    message.error(`操作失败: ${error}`)
  }
}

let unlisten: (() => void) | null = null

onMounted(async () => {
  await loadRules()
  
  unlisten = await listen<SyscallLog>('syscall-event', (event) => {
    const log = event.payload
    logs.value.unshift(log)
    if (logs.value.length > 100) {
      logs.value.pop()
    }
    
    if (log.is_blocked) {
      blockedLogs.value.unshift(log)
      if (blockedLogs.value.length > 50) {
        blockedLogs.value.pop()
      }
      
      dialog.warning({
        title: '⚠️ 拦截事件',
        content: `已拦截 ${log.process_name} (PID: ${log.pid}) 的 ${log.syscall_type} 操作`,
        positiveText: '确定',
      })
    }
    
    const time = new Date().toLocaleTimeString()
    const lastData = chartData.value[chartData.value.length - 1]
    if (lastData && lastData.time === time) {
      if (log.syscall_type === 'openat') lastData.openat++
      if (log.syscall_type === 'write') lastData.write++
      if (log.syscall_type === 'connect') lastData.connect++
      if (log.is_blocked) lastData.blocked++
      updateChart({ ...lastData })
    } else {
      updateChart({
        time,
        openat: log.syscall_type === 'openat' ? 1 : 0,
        write: log.syscall_type === 'write' ? 1 : 0,
        connect: log.syscall_type === 'connect' ? 1 : 0,
        blocked: log.is_blocked ? 1 : 0,
      })
    }
  })
})

onUnmounted(() => {
  if (unlisten) {
    unlisten()
  }
})
</script>

<template>
  <n-layout style="height: 100vh">
    <n-layout-header style="padding: 20px; background: #18a058">
      <div style="display: flex; justify-content: space-between; align-items: center">
        <h1 style="color: white; margin: 0; font-size: 24px">🔒 安全监控工具</h1>
        <div style="display: flex; gap: 12px; align-items: center">
          <n-switch
            v-model:value="blockingEnabled"
            @update:value="toggleBlocking"
            checked-value
            unchecked-value
          />
          <span style="color: white">主动防御</span>
          <n-button
            :type="isMonitoring ? 'error' : 'primary'"
            size="large"
            @click="toggleMonitoring"
          >
            {{ isMonitoring ? '⏹ 停止监控' : '▶ 开始监控' }}
          </n-button>
        </div>
      </div>
    </n-layout-header>
    
    <n-tabs v-model:value="activeTab" type="line" animated style="padding: 0 20px">
      <n-tab-pane name="monitor" tab="📊 实时监控">
        <n-layout-content style="padding: 20px">
          <n-card title="系统调用实时监控" style="margin-bottom: 20px">
            <v-chart :option="chartOption" style="height: 300px; width: 100%" autoresize />
          </n-card>
          
          <n-grid :cols="2" :x-gap="20">
            <n-gi>
              <n-card title="📋 系统调用日志">
                <n-data-table
                  :columns="[
                    { title: '时间', key: 'timestamp', width: 150 },
                    { title: '进程', key: 'process_name', width: 100 },
                    { title: '类型', key: 'syscall_type', width: 80 },
                    { title: '目标', key: 'path' },
                  ]"
                  :data="logs"
                  :pagination="{ pageSize: 10 }"
                  size="small"
                />
              </n-card>
            </n-gi>
            <n-gi>
              <n-card title="🛑 拦截日志" style="border: 2px solid #ff4d4f">
                <n-data-table
                  :columns="[
                    { title: '时间', key: 'timestamp', width: 150 },
                    { title: '进程', key: 'process_name', width: 100 },
                    { title: '类型', key: 'syscall_type', width: 80 },
                    { title: '目标', key: 'path' },
                  ]"
                  :data="blockedLogs"
                  :pagination="{ pageSize: 10 }"
                  size="small"
                />
              </n-card>
            </n-gi>
          </n-grid>
        </n-layout-content>
      </n-tab-pane>
      
      <n-tab-pane name="rules" tab="⚙️ 拦截规则">
        <n-layout-content style="padding: 20px">
          <n-grid :cols="2" :x-gap="20">
            <n-gi>
              <n-card title="📁 文件路径拦截规则">
                <div style="margin-bottom: 16px; display: flex; gap: 8px">
                  <n-input
                    v-model:value="newFilePattern"
                    placeholder="例如: /etc/shadow, /tmp/"
                    style="flex: 1"
                  />
                  <n-button type="primary" @click="addFileRule">添加</n-button>
                </div>
                <n-data-table
                  :columns="[
                    { title: 'ID', key: 'id', width: 60 },
                    { title: '路径模式', key: 'pattern' },
                    { title: '操作', key: 'actions', width: 80, render: (row: FileRule) => 
                      h('n-button', { size: 'small', type: 'error', onClick: () => removeFileRule(row.id) }, { default: () => '删除' })
                    },
                  ]"
                  :data="fileRules"
                  size="small"
                />
              </n-card>
            </n-gi>
            <n-gi>
              <n-card title="🌐 IP地址拦截规则">
                <div style="margin-bottom: 16px; display: flex; gap: 8px">
                  <n-input
                    v-model:value="newIp"
                    placeholder="例如: 192.168.1.1"
                    style="flex: 1"
                  />
                  <n-button type="primary" @click="addIpRule">添加</n-button>
                </div>
                <n-data-table
                  :columns="[
                    { title: 'ID', key: 'id', width: 60 },
                    { title: 'IP地址', key: 'ip' },
                    { title: '操作', key: 'actions', width: 80, render: (row: IpRule) => 
                      h('n-button', { size: 'small', type: 'error', onClick: () => removeIpRule(row.id) }, { default: () => '删除' })
                    },
                  ]"
                  :data="ipRules"
                  size="small"
                />
              </n-card>
            </n-gi>
          </n-grid>
          
          <n-card title="💡 说明" style="margin-top: 20px">
            <n-list>
              <n-list-item>
                <n-thing content-indent>
                  <template #header>文件路径拦截</template>
                  使用子字符串匹配，当进程尝试打开包含指定模式的文件时，系统会拦截该操作
                </n-thing>
              </n-list-item>
              <n-list-item>
                <n-thing content-indent>
                  <template #header>IP地址拦截</template>
                  当进程尝试连接指定IP地址时，系统会拦截该操作
                </n-thing>
              </n-list-item>
              <n-list-item>
                <n-thing content-indent>
                  <template #header>默认规则</template>
                  默认已添加 /etc/shadow 拦截规则，保护敏感文件
                </n-thing>
              </n-list-item>
            </n-list>
          </n-card>
        </n-layout-content>
      </n-tab-pane>
    </n-tabs>
  </n-layout>
</template>

<style>
* {
  margin: 0;
  padding: 0;
  box-sizing: border-box;
}
</style>

/*
 * @Author: wangzhengnan 17611298738@163.com
 * @Date: 2025-03-17 18:15:36
 * @LastEditors: wangzhengnan 17611298738@163.com
 * @LastEditTime: 2025-03-17 18:15:50
 * @FilePath: \前端框架国际化d:\work\编码工具\crypt-tools\src\stores\useEditorStore.js
 * @Description: 这是默认设置,请设置`customMade`, 打开koroFileHeader查看配置 进行设置: https://github.com/OBKoro1/koro1FileHeader/wiki/%E9%85%8D%E7%BD%AE
 */
import { defineStore } from 'pinia'

export const useEditorStore = defineStore('editor', {
  state: () => ({
    components: [],
    selectedId: null,
    dataModel: {
      fields: [
        { name: 'name', type: 'string', label: '名称' },
        { name: 'age', type: 'number', label: '年龄' }
      ],
      data: []
    }
  }),
  actions: {
    addComponent(component) {
      this.components.push({
        id: Symbol(),
        name: component.name,
        props: component.defaultProps,
        children: []
      })
    },
    updateProps(id, props) {
      const comp = this.components.find(c => c.id === id)
      if (comp) Object.assign(comp.props, props)
    },
    addDataItem(item) {
      this.dataModel.data.push(item)
    },
    updateDataItem(id, newData) {
      const index = this.dataModel.data.findIndex(item => item.id === id)
      Object.assign(this.dataModel.data[index], newData)
    },
    deleteDataItem(id) {
      this.dataModel.data = this.dataModel.data.filter(item => item.id !== id)
    }
  }
})
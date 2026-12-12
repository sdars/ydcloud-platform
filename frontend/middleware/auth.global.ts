export default defineNuxtRouteMiddleware(async (to) => {
  const publicRoutes = new Set(['/login', '/register'])
  const normalizedPath = to.path === '/' ? to.path : to.path.replace(/\/+$/, '')
  const auth = useAuth()
  await auth.ensureUser()

  if (publicRoutes.has(normalizedPath)) {
    if (auth.user.value) return navigateTo('/')
    return
  }

  if (!auth.user.value) {
    return navigateTo({ path: '/login', query: { redirect: to.fullPath } })
  }

  if (to.meta.adminOnly && !auth.isAdmin.value) {
    return navigateTo('/')
  }
})
